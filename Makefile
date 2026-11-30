# Makefile -- UNIX-style make for qcbor as a lib and command line test
#
# Copyright (c) 2018-2026, Laurence Lundblade. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
# See BSD-3-Clause license in README.md
#


# The math library is needed for floating-point support. To
# avoid need for it #define QCBOR_DISABLE_FLOAT_HW_USE
LIBS=-lm


# The QCBOR makefile uses a minimum of compiler flags so that it will
# work out-of-the-box with a wide variety of compilers.  For example,
# some compilers error out on some of the warnings flags gcc supports.
# The $(CMD_LINE) variable allows passing in extra flags. This is
# used on the stringent build script that is in
# https://github.com/laurencelundblade/qdv.  This script is used
# before pushes to master (though not yet through an automated build
# process). See "warn:" below.
# Use $(QCBOR_OPT), not $(CMD_LINE), for optimization level
# (e.g. make QCBOR_OPT=-O2").
QCBOR_OPT=-Os
CFLAGS=$(CMD_LINE) -I inc -I test $(QCBOR_OPT) -fPIC


QCBOR_OBJ=src/UsefulBuf.o \
          src/qcbor_main_encode.o \
          src/qcbor_number_encode.o \
          src/qcbor_main_decode.o \
          src/qcbor_spiffy_decode.o \
          src/qcbor_number_decode.o \
          src/qcbor_tag_decode.o \
          src/ieee754.o \
          src/qcbor_err_to_str.o

TEST_OBJ=test/UsefulBuf_Tests.o \
         test/qcbor_encode_tests.o \
         test/qcbor_decode_tests.o \
         test/run_tests.o \
         test/float_tests.o \
         example.o \
         tag-examples.o \
         ub-example.o

COV_FILES=test/*.gcno src/*.gcno test/*.gcda src/*.gcda *.gcno *.gcda *.gcov

.PHONY: all so install uninstall clean warn

all: qcbortest libqcbor.a

so:	libqcbor.so

qcbortest: libqcbor.a $(TEST_OBJ) cmd_line_main.o
	$(CC) -o $@ $^ libqcbor.a $(LIBS)

qcborcov: $(QCBOR_OBJ) $(TEST_OBJ) cmd_line_main.o
	$(CC) -fprofile-arcs -ftest-coverage -o $@ $^ $(LIBS)

libqcbor.a: $(QCBOR_OBJ)
	ar -r $@ $^

# run "make warn" as a handy way to compile with the warning flags
# used in the QCBOR release process. See CFLAGS above.
warn:
	make CMD_LINE="$(CMD_LINE) -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wcast-qual"

# run "make coverage" to build for gcov test coverage tool.
coverage:
	make QCBOR_OPT=-O0 CMD_LINE="$(CMD_LINE) -fprofile-arcs -ftest-coverage" qcborcov


# The shared library is not made by default because of platform
# variability. For example MacOS and Linux behave differently and some
# IoT OS's don't support them at all.
#
# This builds a shared library for local use and testing only. It has no
# SONAME (or install_name on MacOS), so there is deliberately no install
# target for it -- installing an unversioned shared library into a shared
# prefix lets binaries silently bind to an incompatible ABI. Use the CMake
# build for an installable, ABI-versioned shared library.
libqcbor.so: $(QCBOR_OBJ)
	$(CC) -shared $^ $(CFLAGS) -o $@

PUBLIC_INTERFACE=inc/qcbor/UsefulBuf.h \
                 inc/qcbor/qcbor_private.h \
                 inc/qcbor/qcbor_common.h \
                 inc/qcbor/qcbor_config.h \
                 inc/qcbor/qcbor_main_encode.h \
                 inc/qcbor/qcbor_number_encode.h \
                 inc/qcbor/qcbor_tag_encode.h \
                 inc/qcbor/qcbor_decode.h \
                 inc/qcbor/qcbor_main_decode.h \
                 inc/qcbor/qcbor_spiffy_decode.h \
                 inc/qcbor/qcbor_tag_decode.h \
                 inc/qcbor/qcbor_number_decode.h

src/UsefulBuf.o: inc/qcbor/UsefulBuf.h

src/qcbor_main_encode.o: inc/qcbor/UsefulBuf.h \
                         inc/qcbor/qcbor_private.h \
                         inc/qcbor/qcbor_common.h \
                         inc/qcbor/qcbor_config.h \
                         inc/qcbor/qcbor_main_encode.h

src/qcbor_tag_encode.o: inc/qcbor/UsefulBuf.h \
                        inc/qcbor/qcbor_private.h \
                        inc/qcbor/qcbor_common.h \
                        inc/qcbor/qcbor_config.h \
                        inc/qcbor/qcbor_main_encode.h \
                        inc/qcbor/qcbor_number_encode.h \
                        inc/qcbor/qcbor_tag_encode.h \
                        src/ieee754.h

src/qcbor_main_decode.o: inc/qcbor/UsefulBuf.h \
                         inc/qcbor/qcbor_private.h \
                         inc/qcbor/qcbor_common.h \
                         inc/qcbor/qcbor_config.h \
                         inc/qcbor/qcbor_main_decode.h \
                         inc/qcbor/qcbor_spiffy_decode.h \
                         inc/qcbor/qcbor_tag_decode.h \
                         src/decode_nesting.h \
                         src/ieee754.h

src/qcbor_tag_decode.o: inc/qcbor/UsefulBuf.h \
                        inc/qcbor/qcbor_private.h \
                        inc/qcbor/qcbor_common.h \
                        inc/qcbor/qcbor_config.h \
                        inc/qcbor/qcbor_main_decode.h \
                        inc/qcbor/qcbor_spiffy_decode.h \
                        src/decode_nesting.h \
                        inc/qcbor/qcbor_tag_decode.h

src/qcbor_spiffy_decode.o: inc/qcbor/UsefulBuf.h \
                        inc/qcbor/qcbor_private.h \
                        inc/qcbor/qcbor_common.h \
                        inc/qcbor/qcbor_config.h \
                        inc/qcbor/qcbor_main_decode.h \
                        inc/qcbor/qcbor_spiffy_decode.h \
                        src/decode_nesting.h \
                        inc/qcbor/qcbor_tag_decode.h

src/qcbor_number_decode.o: inc/qcbor/UsefulBuf.h \
                           inc/qcbor/qcbor_private.h \
                           inc/qcbor/qcbor_common.h \
                           inc/qcbor/qcbor_config.h \
                           inc/qcbor/qcbor_main_decode.h \
                           inc/qcbor/qcbor_tag_decode.h \
                           inc/qcbor/qcbor_spiffy_decode.h \
                           inc/qcbor/qcbor_number_decode.h \
                           src/ieee754.h

src/ieee754.o:	src/ieee754.h \
                inc/qcbor/qcbor_common.h \
                inc/qcbor/qcbor_config.h

src/qcbor_err_to_str.o: inc/qcbor/qcbor_common.h

example.o:	$(PUBLIC_INTERFACE)
ub-example.o:	$(PUBLIC_INTERFACE)
tag-examples.o:	$(PUBLIC_INTERFACE)

test/run_tests.o: test/UsefulBuf_Tests.h test/float_tests.h test/run_tests.h test/qcbor_encode_tests.h test/qcbor_decode_tests.h inc/qcbor/qcbor_private.h
test/UsefulBuf_Tests.o: test/UsefulBuf_Tests.h inc/qcbor/UsefulBuf.h
test/qcbor_encode_tests.o: test/qcbor_encode_tests.h $(PUBLIC_INTERFACE)
test/qcbor_decode_tests.o: test/qcbor_decode_tests.h $(PUBLIC_INTERFACE)
test/float_tests.o: test/float_tests.h $(PUBLIC_INTERFACE)

cmd_line_main.o: test/run_tests.h $(PUBLIC_INTERFACE)


ifeq ($(PREFIX),)
    PREFIX := /usr/local
endif

install: libqcbor.a $(PUBLIC_INTERFACE)
	install -d $(DESTDIR)$(PREFIX)/lib/
	install -m 644 libqcbor.a $(DESTDIR)$(PREFIX)/lib/
	install -d $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_private.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_common.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_config.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_main_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_spiffy_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_number_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_tag_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_spiffy_decode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_main_encode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_number_encode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_tag_encode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/qcbor_encode.h $(DESTDIR)$(PREFIX)/include/qcbor
	install -m 644 inc/qcbor/UsefulBuf.h $(DESTDIR)$(PREFIX)/include/qcbor

uninstall: libqcbor.a $(PUBLIC_INTERFACE)
	$(RM) -d $(DESTDIR)$(PREFIX)/include/qcbor/*
	$(RM) -d $(DESTDIR)$(PREFIX)/include/qcbor/
	$(RM) $(DESTDIR)$(PREFIX)/lib/libqcbor.a

clean:
	rm -f $(QCBOR_OBJ) $(TEST_OBJ) $(COV_FILES) libqcbor.a cmd_line_main.o libqcbor.a libqcbor.so qcbormin qcbortest
