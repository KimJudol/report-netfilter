
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <cstring>
#include <string.h>
#include <strings.h>   
#include <netinet/ip.h>   
#include <netinet/tcp.h> 
#include <linux/types.h>
#include <linux/netfilter.h>		/* for NF_ACCEPT */
#include <errno.h>

#include <libnetfilter_queue/libnetfilter_queue.h>

static char* host;

void dump(unsigned char* buf, int size) {
	int i;
	for (i = 0; i < size; i++) {
		if (i != 0 && i % 16 == 0)
			printf("\n");
		printf("%02X ", buf[i]);
	}
	printf("\n");
}

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
	      struct nfq_data *nfa, void *userdata)
{
    const char* block_host = (const char*)userdata;
    uint32_t id = 0;
    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
    if (ph) id = ntohl(ph->packet_id);

	unsigned char *data = NULL;
    int len = nfq_get_payload(nfa, &data);	
    if (len <= 0 || !data) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
    }

    if (len < (int)sizeof(struct iphdr)) return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
    struct iphdr *iph = (struct iphdr*)data;
    if (iph->version != 4 || iph->protocol != IPPROTO_TCP) return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
    if (ntohs(iph->frag_off) & 0x1FFF) return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    int ip_hlen = iph->ihl * 4;
    if (ip_hlen < (int)sizeof(struct iphdr) || len < ip_hlen + (int)sizeof(struct tcphdr))
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    struct tcphdr *tcph = (struct tcphdr*)(data + ip_hlen);
    int tcp_hlen = tcph->doff * 4;
    if (tcp_hlen < (int)sizeof(struct tcphdr) || len < ip_hlen + tcp_hlen)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    unsigned char *http = data + ip_hlen + tcp_hlen;
    int http_len = len - (ip_hlen + tcp_hlen);
    if (http_len <= 0) return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

	char *hdr = (char*)http;
	char *hdr_end = (char*)http + http_len;
	char *line = hdr;
	char *host_line = NULL;

	char *header_terminator = NULL;
	for (char *p = hdr; p + 3 < hdr_end; p++) {
		if (p[0]==0x0d && p[1]==0x0a && p[2]==0x0d && p[3]==0x0a) {
			header_terminator = p + 4;
			break;
		}
	}
	if (!header_terminator) header_terminator = hdr_end;

	while (line < header_terminator) {
		char *next = line;
		while (next < header_terminator && *next != '\n') next++;  

		size_t linelen = (size_t)(next - line);
		if (linelen >= 5 && strncasecmp(line, "Host:", 5) == 0) {
			host_line = line;
			break;
		}

		line = (next < header_terminator) ? (next + 1) : header_terminator;
	}

	if (host_line) {
		char *val = host_line + 5;
		while (val < header_terminator && (*val==' ' || *val=='\t')) val++;

		char *end = val;
		while (end < header_terminator &&
			*end!=0x0d && *end!=0x0a && *end!=' ' && *end!='\t') {
			end++;
		}

		size_t host_len = (size_t)(end - val);
		char hostbuf[256];
		size_t copy_len = host_len < sizeof(hostbuf)-1 ? host_len : sizeof(hostbuf)-1;
		memcpy(hostbuf, val, copy_len);
		hostbuf[copy_len] = '\0';

		int drop = 0;
		if (strcasecmp(hostbuf, block_host) == 0)
			drop = 1;

		if (drop) {
			printf("[NFQ] DROP host=%s\n", hostbuf);
			fflush(stdout);
			return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
		}
}
		return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
}

int main(int argc, char **argv)
{
	struct nfq_handle *h;
	struct nfq_q_handle *qh;
	int fd;
	int rv;
	uint32_t queue = 0;
	char buf[4096] __attribute__ ((aligned));

	if (argc == 2) {
		queue = atoi(argv[1]);
		if (queue > 65535) {
			fprintf(stderr, "Usage: %s [<0-65535>]\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}
	host = argv[1];

	printf("opening library handle\n");
	h = nfq_open();
	if (!h) {
		fprintf(stderr, "error during nfq_open()\n");
		exit(1);
	}

	printf("unbinding existing nf_queue handler for AF_INET (if any)\n");
	if (nfq_unbind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_unbind_pf()\n");
		exit(1);
	}

	printf("binding nfnetlink_queue as nf_queue handler for AF_INET\n");
	if (nfq_bind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_bind_pf()\n");
		exit(1);
	}

	printf("binding this socket to queue '%d'\n", queue);
	qh = nfq_create_queue(h, queue, &cb, (void*)host);
	if (!qh) {
		fprintf(stderr, "error during nfq_create_queue()\n");
		exit(1);
	}

	printf("setting copy_packet mode\n");
	if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
		fprintf(stderr, "can't set packet_copy mode\n");
		exit(1);
	}

	printf("setting flags to request UID and GID\n");
	if (nfq_set_queue_flags(qh, NFQA_CFG_F_UID_GID, NFQA_CFG_F_UID_GID)) {
		fprintf(stderr, "This kernel version does not allow to "
				"retrieve process UID/GID.\n");
	}

	printf("setting flags to request security context\n");
	if (nfq_set_queue_flags(qh, NFQA_CFG_F_SECCTX, NFQA_CFG_F_SECCTX)) {
		fprintf(stderr, "This kernel version does not allow to "
				"retrieve security context.\n");
	}

	printf("Waiting for packets...\n");

	fd = nfq_fd(h);

	for (;;) {
		if ((rv = recv(fd, buf, sizeof(buf), 0)) >= 0) {
			nfq_handle_packet(h, buf, rv);
			continue;
		}

		if (rv < 0 && errno == ENOBUFS) {
			printf("losing packets!\n");
			continue;
		}
		perror("recv failed");
		break;
	}

	printf("unbinding from queue 0\n");
	nfq_destroy_queue(qh);

#ifdef INSANE
	/* normally, applications SHOULD NOT issue this command, since
	 * it detaches other programs/sockets from AF_INET, too ! */
	printf("unbinding from AF_INET\n");
	nfq_unbind_pf(h, AF_INET);
#endif

	printf("closing library handle\n");
	nfq_close(h);

	exit(0);
}
