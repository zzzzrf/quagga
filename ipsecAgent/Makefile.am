## Process this file with Automake to create Makefile.in

AM_CPPFLAGS = -I.. -I$(top_srcdir) -I$(top_srcdir)/lib -I$(top_builddir)/lib
DEFS = @DEFS@ -DSYSCONFDIR=\"$(sysconfdir)/\"

AM_CFLAGS = $(WERROR)

sbin_PROGRAMS = ipsecAgent

ipsecAgent_SOURCES = ipsecAgent.c ipsecAgent_vty.c
ipsecAgent_LDADD = ../lib/libzebra.la @LIBCAP@ libipsecagent_backend.a \
		   $(srcdir)/libipsecagent/libipsec_config.a @IPSECAGENT_LIBS@

noinst_LIBRARIES = libipsecagent_backend.a
libipsecagent_backend_a_SOURCES = ipsecAgent_backend.c
libipsecagent_backend_a_CPPFLAGS = -I$(srcdir) -I$(srcdir)/libipsecagent \
				   @IPSECAGENT_CPPFLAGS@ \
				   -include @IPSECAGENT_STRONGSWAN_CONFIG@

noinst_HEADERS = ipsecAgent.h

examplesdir = $(exampledir)
dist_examples_DATA = ipsecAgent.conf.sample
