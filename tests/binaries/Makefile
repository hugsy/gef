CC              =       gcc
WINCC           ?=      x86_64-w64-mingw32-gcc
DEBUG           =       1
CFLAGS          +=      -Wall
SOURCES         =       $(wildcard *.c)
SOURCES         +=      $(wildcard *.cpp)
LINKED          =       $(SOURCES:.c=.out)
LINKED          :=      $(LINKED:.cpp=.out)
LDFLAGS         =
EXTRA_FLAGS     =
TMPDIR          ?=      /tmp

ifeq ($(TARGET), i686)
CFLAGS          +=      -m32
endif

ifeq ($(DEBUG), 1)
CFLAGS          +=      -DDEBUG=1 -ggdb -O0
else
CFLAGS          +=      -O1
endif


.PHONY : all clean

all: $(LINKED)


%.exe : %.c
	@echo "[+] Building '$(TMPDIR)/$@'"
	@mkdir -p $(TMPDIR)
	@$(WINCC) $(CFLAGS) $(EXTRA_FLAGS) -o $(TMPDIR)/$@ $? $(LDFLAGS)

%.out : %.c
	@echo "[+] Building '$(TMPDIR)/$@'"
	@mkdir -p $(TMPDIR)
	@$(CC) $(CFLAGS) $(EXTRA_FLAGS) -o $(TMPDIR)/$@ $? $(LDFLAGS)

%.out : %.cpp
	@echo "[+] Building '$(TMPDIR)/$@'"
	@$(CC) $(CFLAGS) $(EXTRA_FLAGS) -o $(TMPDIR)/$@ $? $(LDFLAGS) -lstdc++

clean :
	@echo "[+] Cleaning stuff"
	@cd $(TMPDIR) && rm -f $(LINKED) $(LINKED:.out=.exe)

format-string-helper.out: EXTRA_FLAGS := -Wno-format-security

checksec-no-canary.out: EXTRA_FLAGS := -fno-stack-protector

# NOTE: If compiling with a older GCC (older than 4.8.4 maybe?) then use `-fno-pie`
checksec-no-pie.out: EXTRA_FLAGS := -no-pie

checksec-no-nx.out: EXTRA_FLAGS := -z execstack

pattern.out: EXTRA_FLAGS := -D_FORTIFY_SOURCE=0 -fno-stack-protector

canary.out: EXTRA_FLAGS := -fstack-protector-all

heap-non-main.out heap-tcache.out heap-multiple-heaps.out: EXTRA_FLAGS := -pthread

heap-bins.out: EXTRA_FLAGS := -Wno-unused-result

default.out: EXTRA_FLAGS := -fstack-protector-all -fpie -pie

collision.out: TMPDIR := $(TMPDIR)/collision-libc
