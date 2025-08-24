APP ?= report-netfilter
SRC ?= report-netfilter.cpp

CC ?= g++
PKG_CONFIG ?= pkg-config

WARNFLAGS := -Wall -Wextra -Wshadow -Wpointer-arith -Wcast-qual -Wcast-align \
             -Wwrite-strings -Wmissing-prototypes -Wformat=2 -Wno-unused-parameter
CFLAGS ?= -O2
CFLAGS += $(WARNFLAGS)

NFQ_CFLAGS := $(shell $(PKG_CONFIG) --cflags libnetfilter_queue 2>/dev/null)
NFQ_LIBS   := $(shell $(PKG_CONFIG) --libs libnetfilter_queue 2>/dev/null)

ifeq ($(strip $(NFQ_LIBS)),)
  NFQ_LIBS := -lnetfilter_queue -lmnl
endif

all: $(APP)

$(APP): $(SRC)
	$(CC) $(CFLAGS) $(NFQ_CFLAGS) $< -o $@ $(NFQ_LIBS)

clean:
	rm -f $(APP) *.o

.PHONY: all clean

