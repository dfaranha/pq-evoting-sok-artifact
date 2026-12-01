CPP      = g++

# The GNU dialect is required for the `Q` suffix on __float128 literals in
# param.h, so the language level is pinned.
STD      = -std=gnu++17

# A params::poly_q is 64 KiB, so it is very easy to write a function whose
# locals silently overflow the stack. Fail loudly instead: 4 MiB is half the
# usual default limit, and every function here is well under it.
WARN     = -Wall -Wframe-larger-than=4194304
OPT      = -O3 -march=native -mtune=native -flto
INCLUDE  = -I include
DEFINE   =
# Extra defines for a build, e.g. make CONFIG="-DTAU=10 -DNTI=8" to shrink the
# proofs enough to run them on a machine without tens of gigabytes of RAM.
CONFIG   =
CFLAGS   = $(STD) $(OPT) $(WARN) -ggdb $(INCLUDE) $(DEFINE) $(CONFIG) -MMD -MP

LIBS     = -lgmp -lmpfr -lquadmath
# LaZer, for every proof of the scheme, is the submodule third_party/lazer,
# LaZer with fixes and speed-ups. Its own Makefile builds it on first use, HEXL
# included; in this artifact it is ../lazer. The proofs are C, compiled with CC
# against LaZer's headers; the C++ code calls them through include/improved/.
CC       = gcc
# The codebases side by side in one directory share one LaZer: ../lazer, the
# same branch, is used instead of the submodule when it is there.
LAZER ?= $(if $(wildcard ../lazer/Makefile),../lazer,third_party/lazer)
LAZER_LIB = $(LAZER)/liblazer.a
HEXL_LIB = $(LAZER)/third_party/hexl-development/build/hexl/lib64/libhexl.a
LAZER_LIBS = $(LAZER_LIB) $(HEXL_LIB) -lmpfr -lgmp -lstdc++
CCFLAGS  = -O3 -march=native -mtune=native -Wall -Wextra -ggdb -I include -I $(LAZER)

OBJ      = obj
BIN      = improved

# The objects bake MSGS, SIZE and the amortization parameters in, and make has
# no way to notice that CONFIG changed since they were built: it compares
# timestamps against the sources, which have not moved. Without this, building
# at one MSGS and then another silently links objects compiled for the first,
# and what you get is an assertion at best. Record CONFIG in a stamp that every
# object depends on, rewritten only when it actually changes so that repeated
# builds at the same settings still do nothing.
# The first rule below is the config stamp, and its target contains a slash, so
# make would take it as the default goal and a bare `make` would build nothing.
.DEFAULT_GOAL := all

STAMP    = $(OBJ)/.config
.PHONY: FORCE
$(STAMP): FORCE | $(OBJ)
	@printf '%s' '$(CONFIG)' | cmp -s - $@ 2>/dev/null || printf '%s' '$(CONFIG)' > $@

COMMON   = $(OBJ)/test.o $(OBJ)/bench.o $(OBJ)/cpucycles.o \
           $(OBJ)/fastrandombytes.o $(OBJ)/randombytes.o

.PHONY: all clean
.SECONDARY:

all: $(BIN)

$(OBJ):
	mkdir -p $(OBJ)

# Support code, compiled once and shared by every binary.
$(OBJ)/%.o: src/%.c $(STAMP) | $(OBJ)
	$(CPP) $(CFLAGS) -c $< -o $@

$(OBJ)/%.o: src/%.cpp $(STAMP) | $(OBJ)
	$(CPP) $(CFLAGS) -c $< -o $@

# LaZer's library and HEXL, built by LaZer's Makefile.
$(LAZER_LIB):
	$(MAKE) -C $(LAZER) liblazer.a
$(HEXL_LIB): $(LAZER_LIB)

# The updated [ABGS23] scheme: MLWE over Z_q[X]/(X^256 + 1), q = 78029075837,
# rank 7 (src/improved/, include/improved/). Its LNP proofs go through LaZer
# (src/improved/lnp.c, C), with parameters generated from
# lazer/improved_{key,ballot,dec}.py by LaZer's lin-codegen.sage.
IMP_OBJ  = $(OBJ)/improved-rq.o $(OBJ)/improved-scheme.o $(OBJ)/improved-flood.o \
	   $(OBJ)/improved-mix.o $(OBJ)/improved-lnp.o $(OBJ)/improved-mixlnp.o

$(OBJ)/improved-%.o: src/improved/%.cpp $(STAMP) | $(OBJ)
	$(CPP) $(CFLAGS) -c $< -o $@

$(OBJ)/improved-lnp.o: src/improved/lnp.c include/improved/lnp.h \
		lazer/improved_key.h lazer/improved_ballot.h lazer/improved_dec.h \
		$(LAZER_LIB) | $(OBJ)
	$(CC) $(CCFLAGS) -c $< -o $@

# The mixing proof drives LaZer's LNP toolbox directly (quadratic relations),
# with parameters lazer/improved_mix.h from lazer/improved_mix.py by the local
# copy of the toolbox codegen in lazer/codegen/ (see README.md).
$(OBJ)/improved-mixlnp.o: src/improved/mixlnp.c include/improved/mixlnp.h \
		include/improved/lnp.h lazer/improved_mix.h $(LAZER_LIB) | $(OBJ)
	$(CC) $(CCFLAGS) -c $< -o $@

improved: src/improved/improved.cpp $(IMP_OBJ) $(OBJ)/sample_z_small.o \
		$(COMMON) $(STAMP)
	$(CPP) $(CFLAGS) src/improved/improved.cpp $(IMP_OBJ) \
		$(OBJ)/sample_z_small.o $(COMMON) -o $@ $(LIBS) $(LAZER_LIBS)

clean:
	rm -rf $(OBJ) $(BIN)

# The object rules drop their dependency files in $(OBJ); the rules that compile
# and link a binary from its source in one step drop theirs next to the binary,
# in the working directory. Both sets have to be included or editing a header
# leaves the binaries stale, which is silent and costs a debugging session.
-include $(wildcard $(OBJ)/*.d) $(wildcard *.d)
