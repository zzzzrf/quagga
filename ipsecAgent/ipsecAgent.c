/* ipsecAgent daemon main routine.
 *
 * This file is part of Quagga.
 *
 * Quagga is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2, or (at your option) any
 * later version.
 *
 * Quagga is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Quagga; see the file COPYING.  If not, write to the
 * Free Software Foundation, Inc., 59 Temple Place - Suite 330, Boston,
 * MA 02111-1307, USA.
 */

#include <zebra.h>

#include <lib/version.h>
#include "getopt.h"
#include "thread.h"
#include "command.h"
#include "memory.h"
#include "log.h"
#include "vty.h"
#include "sigevent.h"
#include "ipsecAgent/ipsecAgent.h"

/* ipsecAgent options. */
static struct option longopts[] =
{
  { "daemon",      no_argument,       NULL, 'd'},
  { "config_file", required_argument, NULL, 'f'},
  { "pid_file",    required_argument, NULL, 'i'},
  { "vty_addr",    required_argument, NULL, 'A'},
  { "vty_port",    required_argument, NULL, 'P'},
  { "dryrun",      no_argument,       NULL, 'C'},
  { "version",     no_argument,       NULL, 'v'},
  { "help",        no_argument,       NULL, 'h'},
  { 0 }
};

/* Master of threads. */
struct thread_master *master;

/* Configuration file and directory. */
static char config_default[] = SYSCONFDIR IPSECAGENT_DEFAULT_CONFIG;
static char *config_file = NULL;

/* Process ID saved for use by init system. */
static const char *pid_file = PATH_IPSECAGENT_PID;

/* VTY bind address and port. */
static char *vty_addr = NULL;
static int vty_port = IPSECAGENT_VTY_PORT;

/* Backend library state. */
static int backend_initialized = 0;

/* Help information display. */
static void
usage (const char *progname, int status)
{
  if (status != 0)
    fprintf (stderr, "Try `%s --help' for more information.\n", progname);
  else
    printf ("Usage : %s [OPTION...]\n\
Daemon which manages IPsec agent configuration.\n\n\
-d, --daemon       Runs in daemon mode\n\
-f, --config_file  Set configuration file name\n\
-i, --pid_file     Set process identifier file name\n\
-A, --vty_addr     Set vty's bind address\n\
-P, --vty_port     Set vty's port number\n\
-C, --dryrun       Check configuration for validity and exit\n\
-v, --version      Print program version\n\
-h, --help         Display this help and exit\n\
\n\
Report bugs to %s\n", progname, ZEBRA_BUG_ADDRESS);

  exit (status);
}

/* SIGHUP handler. */
static void
sighup (void)
{
  zlog_info ("SIGHUP received");
  zlog_info ("ipsecAgent restarting!");

  /* Reload config file. */
  vty_read_config (config_file, config_default);

  /* Create VTY's socket. */
  vty_serv_sock (vty_addr, vty_port, IPSECAGENT_VTYSH_PATH);
}

/* SIGINT / SIGTERM handler. */
static void
sigint (void)
{
  zlog_notice ("Terminating on signal");
  if (backend_initialized)
    {
      ipsec_agent_backend_deinit ();
      backend_initialized = 0;
    }
  if (pid_file)
    unlink (pid_file);
  exit (0);
}

/* SIGUSR1 handler. */
static void
sigusr1 (void)
{
  zlog_rotate (NULL);
}

static struct quagga_signal_t ipsecAgent_signals[] =
{
  {
    .signal = SIGHUP,
    .handler = &sighup,
  },
  {
    .signal = SIGUSR1,
    .handler = &sigusr1,
  },
  {
    .signal = SIGINT,
    .handler = &sigint,
  },
  {
    .signal = SIGTERM,
    .handler = &sigint,
  },
};

/* Main routine of ipsecAgent. */
int
main (int argc, char **argv)
{
  char *p;
  int daemon_mode = 0;
  int dryrun = 0;
  const char *progname;

  /* Set umask before anything for security. */
  umask (0027);

  /* Get program name. */
  p = strrchr (argv[0], '/');
  progname = p ? p + 1 : argv[0];

  /* First of all we need logging init. */
  zlog_default = openzlog (progname, ZLOG_IPSECAGENT,
                           LOG_CONS | LOG_NDELAY | LOG_PID, LOG_DAEMON);

  /* Command line option parse. */
  while (1)
    {
      int opt;

      opt = getopt_long (argc, argv, "df:i:A:P:Cvh", longopts, 0);

      if (opt == EOF)
        break;

      switch (opt)
        {
        case 0:
          break;
        case 'd':
          daemon_mode = 1;
          break;
        case 'f':
          config_file = optarg;
          break;
        case 'i':
          pid_file = optarg;
          break;
        case 'A':
          vty_addr = optarg;
          break;
        case 'P':
          if (strcmp (optarg, "0") == 0)
            {
              vty_port = 0;
              break;
            }
          vty_port = atoi (optarg);
          if (vty_port <= 0 || vty_port > 0xffff)
            vty_port = IPSECAGENT_VTY_PORT;
          break;
        case 'C':
          dryrun = 1;
          break;
        case 'v':
          print_version (progname);
          exit (0);
          break;
        case 'h':
          usage (progname, 0);
          break;
        default:
          usage (progname, 1);
          break;
        }
    }

  /* Prepare master thread. */
  master = thread_master_create ();

  /* Library initialization. */
  signal_init (master, array_size (ipsecAgent_signals), ipsecAgent_signals);
  cmd_init (1);
  vty_init (master);
  memory_init ();
  ipsec_agent_vty_init ();

  /* Get configuration file. */
  vty_read_config (config_file, config_default);

  /* Start execution only if not in dry-run mode. */
  if (dryrun)
    return 0;

  /* Change to the daemon program. */
  if (daemon_mode && daemon (0, 0) < 0)
    {
      zlog_err ("ipsecAgent daemon failed: %s", strerror (errno));
      exit (1);
    }

  /* Pid file create. */
  pid_output (pid_file);

  /* Initialize the IPsec backend library. */
  if (ipsec_agent_backend_init() == false)
  {
	zlog_err ("ipsecAgent backend init failed: %s", strerror (errno));
	exit (1);
  }
  backend_initialized = 1;

  /* Create VTY's socket. */
  vty_serv_sock (vty_addr, vty_port, IPSECAGENT_VTYSH_PATH);

  /* Print banner. */
  zlog_notice ("ipsecAgent %s starting: vty@%d", QUAGGA_VERSION, vty_port);

  /* Execute each thread. */
  thread_main (master);

  /* Not reached. */
  return 0;
}
