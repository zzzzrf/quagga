/* ipsecAgent VTY interface.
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

#include "memory.h"
#include "command.h"
#include "vty.h"
#include "version.h"
#include "ipsecAgent/ipsecAgent.h"

#define IKE_PROPOSAL_DEFAULT_AUTH "sha2_256"
#define IKE_PROPOSAL_DEFAULT_ENC  "aes256"
#define IKE_PROPOSAL_DEFAULT_KE   "modp1024"

#define IPSEC_PROPOSAL_DEFAULT_AUTH "sha2_256"
#define IPSEC_PROPOSAL_DEFAULT_ENC  "aes256"

#define IKE_PEER_DEFAULT_REKEY_TIME (4 * 60 * 60)

static struct cmd_node shared_key_node =
{
  IKE_SHARED_KEY_NODE,
  "%s(ike-shared-key)# ",
  1
};

static struct cmd_node proposal_node =
{
  IKE_SA_PROPOSAL_NODE,
  "%s(sa-proposal)# ",
  1
};

static struct cmd_node ipsec_proposal_node =
{
  IPSEC_SA_PROPOSAL_NODE,
  "%s(ipsec-sa-proposal)# ",
  1
};

static struct cmd_node ike_peer_node =
{
  IKE_PEER_NODE,
  "%s(ike-peer)# ",
  1
};

static struct cmd_node ike_child_node =
{
  IKE_CHILD_NODE,
  "%s(ike-child)# ",
  1
};

DEFUN(no_ike_shared_key,
		no_ike_shared_key_cmd,
		"no ike-shared-key WORD",
		NO_STR
		"Delete IKE shared key\n"
		"Shared key unique name\n")
{
	void *shared_key;

	shared_key = ipsec_agent_shared_key_find(argv[0]);
	if (!shared_key)
	{
		vty_out(vty, "%% IKE shared key %s not found%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_unload_shared_key(shared_key, NULL);

	if (!ipsec_agent_shared_key_destroy(argv[0]))
	{
		vty_out(vty, "%% IKE shared key %s not found%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFUN(ike_shared_key,
		ike_shared_key_cmd,
		"ike-shared-key WORD",
		"Configure IKE shared key\n"
		"Shared key unique name\n")
{
	vty->index = ipsec_agent_shared_key_create((char *)argv[0]);

	if (vty->index == NULL)
	{
		vty_out (vty, "%% Failed to create shared key%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	vty->node = IKE_SHARED_KEY_NODE;
	return CMD_SUCCESS;
}

DEFUN(no_ike_sa_proposal,
		no_ike_sa_proposal_cmd,
		"no ike proposal <1-99>",
		NO_STR
		"Delete IKE SA proposal\n"
		"IKE SA proposal\n"
		"Proposal number\n")
{
	int number = atoi(argv[0]);

	if (!ipsec_agent_ike_proposal_destroy(number))
	{
		vty_out(vty, "%% IKE SA proposal %s not found or in use%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ike_sa_proposal,
		ike_sa_proposal_cmd,
		"ike proposal <1-99>",
		"Configure IKE SA proposal\n"
		"IKE SA proposal\n"
		"Proposal number\n")
{
	int number = atoi(argv[0]);
	bool is_new;

	is_new = (ipsec_agent_ike_proposal_find(number) == NULL);
	vty->index = ipsec_agent_ike_proposal_create(number);

	if (vty->index == NULL)
	{
		vty_out (vty, "%% Failed to create IKE SA proposal %s%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (is_new)
	{
		if (!ipsec_agent_proposal_set_string(vty->index,
					IKE_PROPOSAL_DEFAULT_AUTH) ||
		    !ipsec_agent_proposal_set_string(vty->index,
					IKE_PROPOSAL_DEFAULT_ENC) ||
		    !ipsec_agent_proposal_set_string(vty->index,
					IKE_PROPOSAL_DEFAULT_KE))
		{
			vty_out (vty, "%% Failed to set default algorithms for IKE SA proposal %s%s",
				argv[0], VTY_NEWLINE);
			ipsec_agent_ike_proposal_destroy(number);
			vty->index = NULL;
			return CMD_WARNING;
		}
	}

	vty->node = IKE_SA_PROPOSAL_NODE;
	return CMD_SUCCESS;
}

DEFUN(ike_proposal_auth,
		ike_proposal_auth_cmd,
		"ike authentication-algorithm (sha1|sha2_256|sha2_384|sha2_512|sm3)",
		"Configure IKE authentication algorithm\n"
		"IKE authentication algorithm\n"
		"SHA-1 authentication algorithm\n"
		"SHA-256 authentication algorithm\n"
		"SHA-384 authentication algorithm\n"
		"SHA-512 authentication algorithm\n"
		"SM3 authentication algorithm\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ike_proposal_auth,
		no_ike_proposal_auth_cmd,
		"no ike authentication-algorithm",
		NO_STR
		"Set IKE authentication algorithm to default (" IKE_PROPOSAL_DEFAULT_AUTH ")\n"
		"IKE authentication algorithm\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, IKE_PROPOSAL_DEFAULT_AUTH))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ike_proposal_enc,
		ike_proposal_enc_cmd,
		"ike encryption-algorithm (aes128|aes192|aes256|sm4)",
		"Configure IKE encryption algorithm\n"
		"IKE encryption algorithm\n"
		"AES-128 encryption algorithm\n"
		"AES-192 encryption algorithm\n"
		"AES-256 encryption algorithm\n"
		"SM4 encryption algorithm\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ike_proposal_enc,
		no_ike_proposal_enc_cmd,
		"no ike encryption-algorithm",
		NO_STR
		"Set IKE encryption algorithm to default (" IKE_PROPOSAL_DEFAULT_ENC ")\n"
		"IKE encryption algorithm\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, IKE_PROPOSAL_DEFAULT_ENC))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ike_proposal_ke,
		ike_proposal_ke_cmd,
		"ike key-exchange (modp1024|modp1536|modp2048|modp4096|x25519|mlkem1024)",
		"Configure IKE key exchange method\n"
		"IKE key exchange method\n"
		"MODP 1024-bit Diffie-Hellman group\n"
		"MODP 1536-bit Diffie-Hellman group\n"
		"MODP 2048-bit Diffie-Hellman group\n"
		"MODP 4096-bit Diffie-Hellman group\n"
		"X25519 key exchange\n"
		"ML-KEM-1024 key exchange\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ike_proposal_ke,
		no_ike_proposal_ke_cmd,
		"no ike key-exchange",
		NO_STR
		"Set IKE key exchange method to default (" IKE_PROPOSAL_DEFAULT_KE ")\n"
		"IKE key exchange method\n")
{
	if (!ipsec_agent_proposal_set_string(vty->index, IKE_PROPOSAL_DEFAULT_KE))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ipsec_sa_proposal,
		no_ipsec_sa_proposal_cmd,
		"no ipsec proposal <1-99>",
		NO_STR
		"Delete IPsec SA proposal\n"
		"IPsec SA proposal\n"
		"Proposal number\n")
{
	int number = atoi(argv[0]);

	if (!ipsec_agent_ipsec_proposal_destroy(number))
	{
		vty_out(vty, "%% IPsec SA proposal %s not found or in use%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ipsec_sa_proposal,
		ipsec_sa_proposal_cmd,
		"ipsec proposal <1-99>",
		"Configure IPsec SA proposal\n"
		"IPsec SA proposal\n"
		"Proposal number\n")
{
	int number = atoi(argv[0]);
	bool is_new;

	is_new = (ipsec_agent_ipsec_proposal_find(number) == NULL);
	vty->index = ipsec_agent_ipsec_proposal_create(number);

	if (vty->index == NULL)
	{
		vty_out(vty, "%% Failed to create IPsec SA proposal %s%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (is_new)
	{
		if (!ipsec_agent_ipsec_proposal_set_string(vty->index,
					IPSEC_PROPOSAL_DEFAULT_AUTH) ||
		    !ipsec_agent_ipsec_proposal_set_string(vty->index,
					IPSEC_PROPOSAL_DEFAULT_ENC))
		{
			vty_out(vty, "%% Failed to set default algorithms for IPsec SA proposal %s%s",
				argv[0], VTY_NEWLINE);
			ipsec_agent_ipsec_proposal_destroy(number);
			vty->index = NULL;
			return CMD_WARNING;
		}
	}

	vty->node = IPSEC_SA_PROPOSAL_NODE;
	return CMD_SUCCESS;
}

DEFUN(ipsec_proposal_auth,
		ipsec_proposal_auth_cmd,
		"ipsec authentication-algorithm (sha1|sha2_256|sha2_384|sha2_512|sm3)",
		"Configure IPsec authentication algorithm\n"
		"IPsec authentication algorithm\n"
		"SHA-1 authentication algorithm\n"
		"SHA-256 authentication algorithm\n"
		"SHA-384 authentication algorithm\n"
		"SHA-512 authentication algorithm\n"
		"SM3 authentication algorithm\n")
{
	if (!ipsec_agent_ipsec_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ipsec_proposal_auth,
		no_ipsec_proposal_auth_cmd,
		"no ipsec authentication-algorithm",
		NO_STR
		"Set IPsec authentication algorithm to default (" IPSEC_PROPOSAL_DEFAULT_AUTH ")\n"
		"IPsec authentication algorithm\n")
{
	if (!ipsec_agent_ipsec_proposal_set_string(vty->index,
				IPSEC_PROPOSAL_DEFAULT_AUTH))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ipsec_proposal_enc,
		ipsec_proposal_enc_cmd,
		"ipsec encryption-algorithm (aes128|aes192|aes256|sm4)",
		"Configure IPsec encryption algorithm\n"
		"IPsec encryption algorithm\n"
		"AES-128 encryption algorithm\n"
		"AES-192 encryption algorithm\n"
		"AES-256 encryption algorithm\n"
		"SM4 encryption algorithm\n")
{
	if (!ipsec_agent_ipsec_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ipsec_proposal_enc,
		no_ipsec_proposal_enc_cmd,
		"no ipsec encryption-algorithm",
		NO_STR
		"Set IPsec encryption algorithm to default (" IPSEC_PROPOSAL_DEFAULT_ENC ")\n"
		"IPsec encryption algorithm\n")
{
	if (!ipsec_agent_ipsec_proposal_set_string(vty->index,
				IPSEC_PROPOSAL_DEFAULT_ENC))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ipsec_proposal_ke,
		ipsec_proposal_ke_cmd,
		"ipsec key-exchange (modp1024|modp1536|modp2048|modp4096|x25519|mlkem1024)",
		"Configure IPsec key exchange method\n"
		"IPsec key exchange method\n"
		"MODP 1024-bit Diffie-Hellman group\n"
		"MODP 1536-bit Diffie-Hellman group\n"
		"MODP 2048-bit Diffie-Hellman group\n"
		"MODP 4096-bit Diffie-Hellman group\n"
		"X25519 key exchange\n"
		"ML-KEM-1024 key exchange\n")
{
	if (!ipsec_agent_ipsec_proposal_set_string(vty->index, argv[0]))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(no_ipsec_proposal_ke,
		no_ipsec_proposal_ke_cmd,
		"no ipsec key-exchange",
		NO_STR
		"Set IPsec key exchange method to default (disabled)\n"
		"IPsec key exchange method\n")
{
	if (!ipsec_agent_ipsec_proposal_clear_ke(vty->index))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ike_peer_create,
		ike_peer_create_cmd,
		"ike peer WORD",
		"Configure IKE peer\n"
		"IKE peer configuration\n"
		"Peer name\n")
{
	vty->index = ipsec_agent_peer_create(argv[0]);
	vty->index_sub = NULL;
	vty->node = IKE_PEER_NODE;
	return CMD_SUCCESS;
}

DEFUN(no_ike_peer,
		no_ike_peer_cmd,
		"no ike peer WORD",
		NO_STR
		"Delete IKE peer\n"
		"IKE peer\n"
		"Peer name\n")
{
	void *peer;

	peer = ipsec_agent_peer_find(argv[0]);
	if (!peer)
	{
		vty_out(vty, "%% IKE peer %s not found%s", argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_unload_conn(peer, NULL);

	if (!ipsec_agent_peer_destroy(peer, argv[0]))
	{
		vty_out(vty, "%% IKE peer %s not found%s", argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFUN(peer_child,
		peer_child_cmd,
		"peer child WORD",
		"Configure IKE child\n"
		"IKE child configuration\n"
		"Child name\n")
{
	vty->index_sub = ipsec_agent_peer_child_create(vty->index, argv[0]);
	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% Failed to create IKE child %s%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	vty->node = IKE_CHILD_NODE;
	return CMD_SUCCESS;
}

DEFUN(no_peer_child,
		no_peer_child_cmd,
		"no peer child WORD",
		NO_STR
		"Delete IKE child\n"
		"IKE child\n"
		"Child name\n")
{
	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE peer is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (!ipsec_agent_peer_child_destroy(vty->index, argv[0]))
	{
		vty_out(vty, "%% IKE child %s not found%s", argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}

	vty->index_sub = NULL;
	return CMD_SUCCESS;
}

DEFUN(peer_child_set_start_action,
		peer_child_set_start_action_cmd,
		"peer action (none|trap|start)",
		"Configure IKE child\n"
		"Child start action\n"
		"No action\n"
		"Trap action\n"
		"Start action\n")
{
	unsigned int action;

	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% IKE child is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (strcmp(argv[0], "none") == 0)
		action = 0;
	else if (strcmp(argv[0], "trap") == 0)
		action = 1;
	else
		action = 2;

	if (!ipsec_agent_peer_child_set_start_action(vty->index_sub, action))
	{
		vty_out(vty, "%% Failed to set IKE child start action%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_child_set_ipsec_mode,
		peer_child_set_ipsec_mode_cmd,
		"peer ipsec mode (tunnel|transport)",
		"Configure IKE child\n"
		"IPsec protocol\n"
		"IPsec mode\n"
		"Tunnel mode\n"
		"Transport mode\n")
{
	unsigned int mode;

	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% IKE child is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (strcmp(argv[0], "tunnel") == 0)
		mode = 2;
	else
		mode = 1;

	if (!ipsec_agent_peer_child_set_ipsec_mode(vty->index_sub, mode))
	{
		vty_out(vty, "%% Failed to set IKE child IPsec mode%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_child_set_proposal_number,
		peer_child_set_proposal_number_cmd,
		"peer ipsec proposal <1-99>",
		"Configure IKE child\n"
		"IPsec protocol\n"
		"IPsec SA proposal\n"
		"Proposal number\n")
{
	unsigned int number;

	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% IKE child is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	number = atoi(argv[0]);
	if (!ipsec_agent_peer_child_set_proposal_number(vty->index_sub, number))
	{
		vty_out(vty, "%% IPsec SA proposal %s not found%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_child_set_local_ts,
		peer_child_set_local_ts_cmd,
		"peer local ts WORD",
		"Configure IKE child\n"
		"Local traffic selector\n"
		"Traffic selector\n"
		"Traffic selector, e.g. 10.5.0.0/23, 10.1.0.1/32[udp/1234-1235]\n")
{
	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% IKE child is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (!ipsec_agent_peer_child_set_local_ts(vty->index_sub, argv[0]))
	{
		vty_out(vty, "%% Failed to set IKE child local traffic selector%s",
			VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_child_set_remote_ts,
		peer_child_set_remote_ts_cmd,
		"peer remote ts WORD",
		"Configure IKE child\n"
		"Remote traffic selector\n"
		"Traffic selector\n"
		"Traffic selector, e.g. 10.5.0.0/23, 10.1.0.1/32[udp/1234-1235]\n")
{
	if (vty->index_sub == NULL)
	{
		vty_out(vty, "%% IKE child is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	if (!ipsec_agent_peer_child_set_remote_ts(vty->index_sub, argv[0]))
	{
		vty_out(vty, "%% Failed to set IKE child remote traffic selector%s",
			VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_load,
		peer_load_cmd,
		"peer load",
		"IKE peer configuration\n"
		"Load connection configuration\n")
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE peer is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	fp = open_memstream(&buf, &len);
	if (fp == NULL)
	{
		vty_out(vty, "%% Failed to allocate dump buffer%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_load_conn(vty->index, fp);
	fclose(fp);

	if (buf)
	{
		vty_out(vty, "%s", buf);
		free(buf);
	}

	return CMD_SUCCESS;
}

DEFUN(peer_unload,
		peer_unload_cmd,
		"peer unload",
		"IKE peer configuration\n"
		"Unload connection configuration\n")
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE peer is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	fp = open_memstream(&buf, &len);
	if (fp == NULL)
	{
		vty_out(vty, "%% Failed to allocate dump buffer%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_unload_conn(vty->index, fp);
	fclose(fp);

	if (buf)
	{
		vty_out(vty, "%s", buf);
		free(buf);
	}

	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_proposal,
		peer_set_ike_proposal_cmd,
		"peer ike proposal <1-99>",
		"Configure IKE peer\n"
		"IKE protocol\n"
		"IKE SA proposal\n"
		"Proposal number\n")
{
	unsigned int number;

	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE peer is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	number = atoi(argv[0]);
	if (!ipsec_agent_peer_set_ike_proposal_number(vty->index, number))
	{
		vty_out(vty, "%% IKE SA proposal %s not found%s",
			argv[0], VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_local_addr,
		peer_set_ike_local_addr_cmd,
		"peer local address (A.B.C.D|X:X::X:X)",
		"Configure IKE peer local address\n"
		"Local endpoint\n"
		"Local address\n"
		"IPv4 address\n"
		"IPv6 address\n")
{
	union sockunion su;
	if (str2sockunion(argv[0], &su) < 0)
		return CMD_WARNING;

	if (su.sa.sa_family == AF_INET)
	{
		if (!ipsec_agent_peer_set_local_addr(vty->index, argv[0]))
		{
			return CMD_WARNING;
		}
	}
	else if (su.sa.sa_family == AF_INET6)
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_remote_addr,
		peer_set_ike_remote_addr_cmd,
		"peer remote address (A.B.C.D|X:X::X:X)",
		"Configure IKE peer remote address\n"
		"Remote endpoint\n"
		"Remote address\n"
		"IPv4 address\n"
		"IPv6 address\n")
{
	union sockunion su;
	if (str2sockunion(argv[0], &su) < 0)
		return CMD_WARNING;

	if (su.sa.sa_family == AF_INET)
	{
		if (!ipsec_agent_peer_set_remote_addr(vty->index, argv[0]))
		{
			return CMD_WARNING;
		}
	}
	else if (su.sa.sa_family == AF_INET6)
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_local_auth,
		peer_set_ike_local_auth_cmd,
		"peer local authentication (psk|pubkey)",
		"Configure IKE peer\n"
		"Peer local authentication\n"
		"Authentication method\n"
		"Pre-shared key authentication\n"
		"Public key authentication\n")
{
	unsigned int auth_type = 2;

	if (strcmp(argv[0], "psk") == 0)
		auth_type = 2;
	else if (strcmp(argv[0], "pubkey") == 0)
		auth_type = 1;
	else
		return CMD_WARNING;

	if (!ipsec_agent_peer_set_local_auth(vty->index, auth_type))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_remote_auth,
		peer_set_ike_remote_auth_cmd,
		"peer remote authentication (psk|pubkey)",
		"Configure IKE peer\n"
		"Peer remote authentication\n"
		"Authentication method\n"
		"Pre-shared key authentication\n"
		"Public key authentication\n")
{
	unsigned int auth_type = 2;

	if (strcmp(argv[0], "psk") == 0)
		auth_type = 2;
	else if (strcmp(argv[0], "pubkey") == 0)
		auth_type = 1;
	else
		return CMD_WARNING;

	if (!ipsec_agent_peer_set_remote_auth(vty->index, auth_type))
	{
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_local_id,
		peer_set_ike_local_id_cmd,
		"peer local id WORD",
		"Configure IKE peer local identity\n"
		"Local endpoint\n"
		"Local identity\n"
		"Identity string\n")
{
	if (!ipsec_agent_peer_set_local_id(vty->index, argv[0]))
	{
		vty_out(vty, "%% Failed to set IKE peer local identity%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_remote_id,
		peer_set_ike_remote_id_cmd,
		"peer remote id WORD",
		"Configure IKE peer remote identity\n"
		"Remote endpoint\n"
		"Remote identity\n"
		"Identity string\n")
{
	if (!ipsec_agent_peer_set_remote_id(vty->index, argv[0]))
	{
		vty_out(vty, "%% Failed to set IKE peer remote identity%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_aggressive,
		peer_set_ike_aggressive_cmd,
		"peer aggressive (enable|disable)",
		"Configure IKE peer\n"
		"IKE aggressive mode\n"
		"Enable aggressive mode\n"
		"Disable aggressive mode\n")
{
	bool aggressive;

	aggressive = (strcmp(argv[0], "enable") == 0);
	if (!ipsec_agent_peer_set_aggressive(vty->index, aggressive))
	{
		vty_out(vty, "%% Failed to set IKE peer aggressive mode%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_ike_rekey,
		peer_set_ike_rekey_cmd,
		"peer ike rekey <0-4294967295>",
		"Configure IKE peer\n"
		"IKE protocol\n"
		"IKE rekey time\n"
		"Rekey time in seconds\n")
{
	uint64_t rekey;

	rekey = strtoull(argv[0], NULL, 10);
	if (!ipsec_agent_peer_set_ike_rekey(vty->index, rekey))
	{
		vty_out(vty, "%% Failed to set IKE peer rekey time%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(peer_set_version,
		peer_set_version_cmd,
		"peer version (ike_v1|ike_v2|ike_sm)",
		"Configure IKE peer version\n"
		"IKE version\n"
		"IKEv1\n"
		"IKEv2\n"
		"IKEv1 SM\n")
{
	unsigned int version;

	if (strcmp(argv[0], "ike_v1") == 0)
	{
		version = 1;
	}
	else if (strcmp(argv[0], "ike_v2") == 0)
	{
		version = 2;
	}
	else
	{
		version = 3;
	}

	if (!ipsec_agent_peer_set_ike_version(vty->index, version))
	{
		vty_out(vty, "%% Failed to set IKE peer version%s", VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(ike_shared_key_secret_simple,
		ike_shared_key_secret_simple_cmd,
		"secret simple WORD",
		"Configure IKE pre-shared key\n"
		"Input plaintext pre-shared key\n"
		"Key string\n")
{
	if (!ipsec_agent_shared_key_set_ike_key(vty->index,
				(unsigned char *)argv[0], strlen(argv[0])))
	{
		vty_out(vty, "%% Failed to set shared key%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFUN(ike_shared_key_secret_cipher,
		ike_shared_key_secret_cipher_cmd,
		"secret cipher WORD",
		"Configure IKE pre-shared key\n"
		"Input encrypted pre-shared key\n"
		"Encrypted key string\n")
{
	if (!ipsec_agent_shared_key_set_ike_key(vty->index,
				(unsigned char *)argv[0], strlen(argv[0])))
	{
		vty_out(vty, "%% Failed to set shared key%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFUN(ike_shared_key_owners,
		ike_shared_key_owners_cmd,
		"owners WORD",
		"Configure IKE shared key owners\n"
		"Comma-separated owner identities (e.g. alice,bob,dave)\n")
{
	int count;

	count = ipsec_agent_shared_key_set_owners(vty->index, argv[0]);
	if (count <= 0)
	{
		vty_out(vty, "%% Failed to set shared key owners: invalid or empty list%s",
			VTY_NEWLINE);
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFUN(ike_shared_key_load,
		ike_shared_key_load_cmd,
		"secret load",
		"Configure IKE pre-shared key\n"
		"Load shared key configuration\n")
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE shared key is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	fp = open_memstream(&buf, &len);
	if (fp == NULL)
	{
		vty_out(vty, "%% Failed to allocate dump buffer%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_load_shared_key(vty->index, fp);
	fclose(fp);

	if (buf)
	{
		vty_out(vty, "%s", buf);
		free(buf);
	}

	return CMD_SUCCESS;
}

DEFUN(ike_shared_key_unload,
		ike_shared_key_unload_cmd,
		"secret unload",
		"Configure IKE pre-shared key\n"
		"Unload shared key configuration\n")
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	if (vty->index == NULL)
	{
		vty_out(vty, "%% IKE shared key is not configured%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	fp = open_memstream(&buf, &len);
	if (fp == NULL)
	{
		vty_out(vty, "%% Failed to allocate dump buffer%s", VTY_NEWLINE);
		return CMD_WARNING;
	}

	ipsec_agent_vici_req_unload_shared_key(vty->index, fp);
	fclose(fp);

	if (buf)
	{
		vty_out(vty, "%s", buf);
		free(buf);
	}

	return CMD_SUCCESS;
}

/* Show ipsecAgent status. */
DEFUN (show_ipsec_agent,
       show_ipsec_agent_cmd,
       "show ipsec-agent backend",
       SHOW_STR
       "IPsec agent information\n")
{
	char version[64];
	vty_out(vty, "Quagga IPsec Agent %s%s", QUAGGA_VERSION, VTY_NEWLINE);

	if (ipsec_agent_get_version(version, sizeof(version)))
		vty_out(vty, "IPsec Backend: %s%s", version, VTY_NEWLINE);
	else
		vty_out(vty, "IPsec Backend: not configured%s", VTY_NEWLINE);

	return CMD_SUCCESS;
}

struct ipsec_shared_key_write_ctx {
	struct vty *vty;
	int written;
};

static void ipsec_agent_vty_shared_key_walk_cb(
		void *arg, const char *unique,
		const unsigned char *secret, size_t secret_len,
		const char *owners)
{
	struct ipsec_shared_key_write_ctx *ctx = arg;
	struct vty *vty = ctx->vty;

	vty_out (vty, "ike-shared-key %s%s", unique, VTY_NEWLINE);

	if (secret && secret_len)
	{
		vty_out (vty, " secret simple %.*s%s", (int) secret_len, secret, VTY_NEWLINE);
	}

	if (owners && owners[0])
		vty_out (vty, " owners %s%s", owners, VTY_NEWLINE);

	vty_out (vty, " exit%s", VTY_NEWLINE);
	ctx->written++;
}

static int ike_shared_key_config_write(struct vty *vty)
{
	struct ipsec_shared_key_write_ctx ctx = { vty, 0 };

	ipsec_agent_shared_key_walk(ipsec_agent_vty_shared_key_walk_cb, &ctx);
	return ctx.written;
}

struct ipsec_agent_proposal_write_ctx {
	struct vty *vty;
	int written;
};

static void ike_proposal_write_cb(
		void *arg, const struct ipsec_agent_proposal_info *info)
{
	struct ipsec_agent_proposal_write_ctx *ctx = arg;
	struct vty *vty = ctx->vty;

	vty_out(vty, "ike proposal %u%s", info->number, VTY_NEWLINE);
	if (info->auth)
		vty_out(vty, " ike authentication-algorithm %s%s",
			info->auth, VTY_NEWLINE);
	if (info->enc)
		vty_out(vty, " ike encryption-algorithm %s%s",
			info->enc, VTY_NEWLINE);
	if (info->ke)
		vty_out(vty, " ike key-exchange %s%s",
			info->ke, VTY_NEWLINE);
	vty_out(vty, " exit%s", VTY_NEWLINE);
	ctx->written++;
}

static int ike_proposal_config_write(struct vty *vty)
{
	struct ipsec_agent_proposal_write_ctx ctx = { vty, 0 };

	ipsec_agent_ike_proposal_walk(ike_proposal_write_cb, &ctx);
	return ctx.written;
}

static void ipsec_proposal_write_cb(
		void *arg, const struct ipsec_agent_proposal_info *info)
{
	struct ipsec_agent_proposal_write_ctx *ctx = arg;
	struct vty *vty = ctx->vty;

	vty_out(vty, "ipsec proposal %u%s", info->number, VTY_NEWLINE);
	if (info->auth)
		vty_out(vty, " ipsec authentication-algorithm %s%s",
			info->auth, VTY_NEWLINE);
	if (info->enc)
		vty_out(vty, " ipsec encryption-algorithm %s%s",
			info->enc, VTY_NEWLINE);
	if (info->ke)
		vty_out(vty, " ipsec key-exchange %s%s",
			info->ke, VTY_NEWLINE);
	vty_out(vty, " exit%s", VTY_NEWLINE);
	ctx->written++;
}

static int ipsec_proposal_config_write(struct vty *vty)
{
	struct ipsec_agent_proposal_write_ctx ctx = { vty, 0 };

	ipsec_agent_ipsec_proposal_walk(ipsec_proposal_write_cb, &ctx);
	return ctx.written;
}

static const char *ike_peer_auth_name(unsigned int auth)
{
	switch (auth)
	{
		case 1:
			return "pubkey";
		case 2:
			return "psk";
		default:
			return NULL;
	}
}

static void ike_child_config_write_cb(
		void *arg, const struct ipsec_agent_child_info *info)
{
	struct vty *vty = arg;
	const char *action = NULL;

	vty_out(vty, " peer child %s%s",
		info->name ? info->name : "", VTY_NEWLINE);

	if (info->start_action == 0)
		action = "none";
	else if (info->start_action == 2)
		action = "start";

	if (info->mode == 1)
		vty_out(vty, "  peer ipsec mode transport%s", VTY_NEWLINE);

	if (info->proposal_number)
		vty_out(vty, "  peer ipsec proposal %u%s",
			info->proposal_number, VTY_NEWLINE);

	if (info->local_ts && info->local_ts[0])
		vty_out(vty, "  peer local ts %s%s",
			info->local_ts, VTY_NEWLINE);

	if (info->remote_ts && info->remote_ts[0])
		vty_out(vty, "  peer remote ts %s%s",
			info->remote_ts, VTY_NEWLINE);
	if (action)
		vty_out(vty, "  peer action %s%s", action, VTY_NEWLINE);

	vty_out(vty, "  exit%s", VTY_NEWLINE);
}

struct ike_peer_write_ctx {
	struct vty *vty;
	int written;
};

static void ike_peer_write_cb(void *arg, void *peer,
                              const struct ipsec_agent_peer_info *info)
{
	struct ike_peer_write_ctx *ctx = arg;
	struct vty *vty = ctx->vty;
	const char *auth;

	vty_out(vty, "ike peer %s%s",
		info->name ? info->name : "", VTY_NEWLINE);

	if (info->version == 1)
		vty_out(vty, " peer version ike_v1%s", VTY_NEWLINE);
	else if (info->version == 3)
		vty_out(vty, " peer version ike_sm%s", VTY_NEWLINE);

	if (info->ike_proposal_number)
		vty_out(vty, " peer ike proposal %u%s",
			info->ike_proposal_number, VTY_NEWLINE);

	if (info->local_addr)
		vty_out(vty, " peer local address %s%s",
			info->local_addr, VTY_NEWLINE);

	if (info->remote_addr)
		vty_out(vty, " peer remote address %s%s",
			info->remote_addr, VTY_NEWLINE);

	auth = ike_peer_auth_name(info->local_auth);
	if (auth)
		vty_out(vty, " peer local authentication %s%s",
			auth, VTY_NEWLINE);

	auth = ike_peer_auth_name(info->remote_auth);
	if (auth)
		vty_out(vty, " peer remote authentication %s%s",
			auth, VTY_NEWLINE);

	if (info->local_id)
		vty_out(vty, " peer local id %s%s",
			info->local_id, VTY_NEWLINE);

	if (info->remote_id)
		vty_out(vty, " peer remote id %s%s",
			info->remote_id, VTY_NEWLINE);

	if (info->aggressive)
		vty_out(vty, " peer aggressive enable%s", VTY_NEWLINE);

	if (info->rekey_time != IKE_PEER_DEFAULT_REKEY_TIME)
		vty_out(vty, " peer ike rekey %llu%s",
			(unsigned long long)info->rekey_time, VTY_NEWLINE);

	ipsec_agent_peer_child_walk(peer, ike_child_config_write_cb, vty);

	vty_out(vty, " exit%s", VTY_NEWLINE);
	ctx->written++;
}

static int ike_peer_config_write(struct vty *vty)
{
	struct ike_peer_write_ctx ctx = { vty, 0 };

	ipsec_agent_peer_walk(ike_peer_write_cb, &ctx);
	return ctx.written;
}

/* Install ipsecAgent VTY commands. */
void ipsec_agent_vty_init(void)
{
	install_node(&shared_key_node, ike_shared_key_config_write);
	install_node(&proposal_node, ike_proposal_config_write);
	install_node(&ipsec_proposal_node, ipsec_proposal_config_write);
	install_node(&ike_peer_node, ike_peer_config_write);
	install_node(&ike_child_node, NULL);

	install_default(IKE_SHARED_KEY_NODE);
	install_default(IKE_SA_PROPOSAL_NODE);
	install_default(IPSEC_SA_PROPOSAL_NODE);
	install_default(IKE_PEER_NODE);
	install_default(IKE_CHILD_NODE);

	install_element(VIEW_NODE, &show_ipsec_agent_cmd);
	/* shared key */
	install_element(CONFIG_NODE, &ike_shared_key_cmd);
	install_element(CONFIG_NODE, &no_ike_shared_key_cmd);
	install_element(IKE_SHARED_KEY_NODE, &ike_shared_key_secret_simple_cmd);
	install_element(IKE_SHARED_KEY_NODE, &ike_shared_key_secret_cipher_cmd);
	install_element(IKE_SHARED_KEY_NODE, &ike_shared_key_owners_cmd);
	install_element(IKE_SHARED_KEY_NODE, &ike_shared_key_load_cmd);
	install_element(IKE_SHARED_KEY_NODE, &ike_shared_key_unload_cmd);

	/* IKE proposal */
	install_element(CONFIG_NODE, &ike_sa_proposal_cmd);
	install_element(CONFIG_NODE, &no_ike_sa_proposal_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &ike_proposal_auth_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &no_ike_proposal_auth_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &ike_proposal_enc_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &no_ike_proposal_enc_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &ike_proposal_ke_cmd);
	install_element(IKE_SA_PROPOSAL_NODE, &no_ike_proposal_ke_cmd);

	/* IPsec proposal */
	install_element(CONFIG_NODE, &ipsec_sa_proposal_cmd);
	install_element(CONFIG_NODE, &no_ipsec_sa_proposal_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &ipsec_proposal_auth_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &no_ipsec_proposal_auth_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &ipsec_proposal_enc_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &no_ipsec_proposal_enc_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &ipsec_proposal_ke_cmd);
	install_element(IPSEC_SA_PROPOSAL_NODE, &no_ipsec_proposal_ke_cmd);

	/* IKE peer */
	install_element(CONFIG_NODE, &ike_peer_create_cmd);
	install_element(CONFIG_NODE, &no_ike_peer_cmd);
	install_element(IKE_PEER_NODE, &peer_set_version_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_proposal_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_local_addr_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_remote_addr_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_local_auth_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_remote_auth_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_local_id_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_remote_id_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_aggressive_cmd);
	install_element(IKE_PEER_NODE, &peer_set_ike_rekey_cmd);
	install_element(IKE_PEER_NODE, &peer_child_cmd);
	install_element(IKE_PEER_NODE, &no_peer_child_cmd);
	install_element(IKE_PEER_NODE, &peer_load_cmd);
	install_element(IKE_PEER_NODE, &peer_unload_cmd);

	/* IKE child */
	install_element(IKE_CHILD_NODE, &peer_child_set_start_action_cmd);
	install_element(IKE_CHILD_NODE, &peer_child_set_ipsec_mode_cmd);
	install_element(IKE_CHILD_NODE, &peer_child_set_proposal_number_cmd);
	install_element(IKE_CHILD_NODE, &peer_child_set_local_ts_cmd);
	install_element(IKE_CHILD_NODE, &peer_child_set_remote_ts_cmd);
}
