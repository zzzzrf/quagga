/*
 * ipsecAgent daemon definitions.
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

#ifndef _ZEBRA_IPSECAGENT_H
#define _ZEBRA_IPSECAGENT_H

#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IPSECAGENT_DEFAULT_CONFIG "ipsecAgent.conf"

/* Default VTY port.  Zero means only the vtysh UNIX socket is used. */
#define IPSECAGENT_VTY_PORT 0

typedef void (*ipsec_agent_shared_key_walk_cb)(
		void *arg, const char *unique,
		const unsigned char *secret, size_t secret_len,
		const char *owners);

extern void ipsec_agent_shared_key_walk(
		ipsec_agent_shared_key_walk_cb cb, void *arg);

struct ipsec_agent_proposal_info
{
	unsigned int number;
	const char *auth;
	const char *enc;
	const char *ke;
};

typedef void (*ipsec_agent_proposal_walk_cb)(
		void *arg, const struct ipsec_agent_proposal_info *info);

extern void ipsec_agent_ike_proposal_walk(
		ipsec_agent_proposal_walk_cb cb, void *arg);
extern void ipsec_agent_ipsec_proposal_walk(
		ipsec_agent_proposal_walk_cb cb, void *arg);

struct ipsec_agent_child_info
{
	const char *name;
	unsigned int start_action;
	unsigned int mode;
	unsigned int proposal_number;
	const char *local_ts;
	const char *remote_ts;
};

typedef void (*ipsec_agent_child_walk_cb)(
		void *arg, const struct ipsec_agent_child_info *info);

struct ipsec_agent_peer_info
{
	const char *name;
	const char *local_addr;
	const char *remote_addr;
	unsigned int version;
	bool aggressive;
	uint64_t rekey_time;
	unsigned int ike_proposal_number;
	unsigned int local_auth;
	unsigned int remote_auth;
	const char *local_id;
	const char *remote_id;
};

typedef void (*ipsec_agent_peer_walk_cb)(
		void *arg, void *peer, const struct ipsec_agent_peer_info *info);

extern void ipsec_agent_peer_walk(
		ipsec_agent_peer_walk_cb cb, void *arg);
extern void ipsec_agent_peer_child_walk(
		void *peer, ipsec_agent_child_walk_cb cb, void *arg);

struct thread_master;

/* Master of threads. */
extern struct thread_master *master;

/* Initialize ipsecAgent VTY commands. */
extern void ipsec_agent_vty_init (void);

/* Initialize/deinitialize IPsec backend. */
extern bool ipsec_agent_backend_init (void);
extern void ipsec_agent_backend_deinit (void);

/* Backend operations used by the VTY commands. */
extern bool ipsec_agent_get_version (char *version, size_t len);
extern void *ipsec_agent_shared_key_create(const char *unique);
extern void *ipsec_agent_shared_key_find(const char *unique);
extern bool ipsec_agent_shared_key_destroy(const char *unique);
extern bool ipsec_agent_shared_key_set_ike_key (void *shared_key,
                                         unsigned char *secret, size_t len);
extern int ipsec_agent_shared_key_set_owners(void *shared_key, const char *owners);
extern const char *ipsec_agent_shared_key_unique (void *shared_key);

extern void *ipsec_agent_ike_proposal_create(int number);
extern void *ipsec_agent_ike_proposal_find(int number);
extern bool ipsec_agent_proposal_set_string(void *handle, const char *proposal_str);
extern bool ipsec_agent_ike_proposal_destroy(int number);

extern void *ipsec_agent_ipsec_proposal_create(int number);
extern void *ipsec_agent_ipsec_proposal_find(int number);
extern bool ipsec_agent_ipsec_proposal_set_string(void *handle,
                                                  const char *proposal_str);
extern bool ipsec_agent_ipsec_proposal_clear_ke(void *handle);
extern bool ipsec_agent_ipsec_proposal_destroy(int number);

extern void *ipsec_agent_peer_create(const char *name);
extern void *ipsec_agent_peer_find(const char *name);
extern bool ipsec_agent_peer_destroy(void *peer, const char *name);
extern bool ipsec_agent_peer_set_ike_version(void *peer, unsigned int version);
extern bool ipsec_agent_vici_req_load_conn(void *peer, FILE *out);
extern bool ipsec_agent_vici_req_unload_conn(void *peer, FILE *out);
extern bool ipsec_agent_vici_req_load_shared_key(void *shared_key, FILE *out);
extern bool ipsec_agent_vici_req_unload_shared_key(void *shared_key, FILE *out);
extern bool ipsec_agent_peer_set_ike_proposal_number(void *peer, unsigned int number);
extern bool ipsec_agent_peer_set_local_addr(void *peer, const char *addr);
extern bool ipsec_agent_peer_set_remote_addr(void *peer, const char *addr);
extern bool ipsec_agent_peer_set_local_auth(void *peer, unsigned int type);
extern bool ipsec_agent_peer_set_remote_auth(void *peer, unsigned int type);
extern bool ipsec_agent_peer_set_local_id(void *peer, const char *id);
extern bool ipsec_agent_peer_set_remote_id(void *peer, const char *id);
extern bool ipsec_agent_peer_set_aggressive(void *peer, bool aggressive);
extern bool ipsec_agent_peer_set_ike_rekey(void *peer, uint64_t rekey);

extern void *ipsec_agent_peer_child_create(void *peer, const char *name);
extern bool ipsec_agent_peer_child_destroy(void *peer, const char *name);
extern bool ipsec_agent_peer_child_set_start_action(void *child,
                                                    unsigned int action);
extern bool ipsec_agent_peer_child_set_ipsec_mode(void *child,
                                                  unsigned int mode);
extern bool ipsec_agent_peer_child_set_proposal_number(void *child,
                                                       unsigned int number);
extern bool ipsec_agent_peer_child_set_local_ts(void *child,
                                                const char *local_ts);
extern bool ipsec_agent_peer_child_set_remote_ts(void *child,
                                                 const char *remote_ts);
#endif /* _ZEBRA_IPSECAGENT_H */
