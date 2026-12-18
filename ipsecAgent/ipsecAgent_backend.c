/*
 * ipsecAgent strongSwan backend implementation.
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

#include <stdio.h>
#include <string.h>

#include "ipsecAgent.h"
#include "ipsecConfig.h"

static vici_conn_t *vici_conn;

bool ipsec_agent_backend_init(void)
{
	agent_ipsec_init();
	vici_conn = vici_connect((char *)AGENT_VICI_URI);
	return vici_conn != NULL;
}

void ipsec_agent_backend_deinit(void)
{
	if (vici_conn)
	{
		vici_disconnect(vici_conn);
		vici_conn = NULL;
	}
	agent_ipsec_deinit();
}

bool ipsec_agent_get_version(char *version, size_t len)
{
	vici_req_t *req;
	vici_res_t *res;
	char *ver;

	if (!version || len == 0)
		return false;

	req = agent_vici_req_version();
	res = req ? vici_submit(req, vici_conn) : NULL;
	if (!res)
		return false;

	ver = vici_find_str(res, (char *)"", (char *)"version");
	snprintf(version, len, "strongSwan %s", ver ? ver : "unknown");
	vici_free_res(res);
	return true;
}

void *ipsec_agent_shared_key_create(const char *unique)
{
	if (!unique)
		return NULL;

	return agent_shared_key_create((char *)unique);
}

void *ipsec_agent_shared_key_find(const char *unique)
{
	return agent_shared_key_find((char *)unique);
}

bool ipsec_agent_shared_key_destroy(const char *unique)
{
	if (!unique)
		return false;

	return agent_shared_key_destory((char *)unique);
}

bool ipsec_agent_shared_key_set_ike_key (void *shared_key,
                                         unsigned char *secret, size_t len)
{
	return agent_shared_key_set_ike_key(shared_key, secret, len);
}

int ipsec_agent_shared_key_set_owners(void *shared_key, const char *owners)
{
	if (!shared_key || !owners)
		return 0;

	return agent_shared_key_set_owners(shared_key, (char *)owners);
}

const char *ipsec_agent_shared_key_unique(void *handle)
{
	agent_shared_key_t *key = handle;
	return key ? key->unique : NULL;
}

void ipsec_agent_shared_key_walk(
		ipsec_agent_shared_key_walk_cb cb, void *arg)
{
	enumerator_t *enumerator = NULL;
	agent_shared_key_t *key;

	if (!agent_shared_key_list)
		return ;
	enumerator = agent_shared_key_list->create_enumerator(agent_shared_key_list);
	while (enumerator->enumerate(enumerator, &key))
	{
		chunk_t data;
		size_t len = 0;
		char owners[512] = {0};
		enumerator_t *e_id;
		identification_t *owner;

		if (!key->shared_key)
			continue;
		data = key->shared_key->get_key(key->shared_key);
		e_id = key->owners->create_enumerator(key->owners);
		while (e_id->enumerate(e_id, &owner))
		{
			if (len >= sizeof(owners))
				break;

			len = snprintf(owners + len, sizeof(owners) - len,
					"%s%Y", len ? "," : "", owner);
		}
		e_id->destroy(e_id);
		cb(arg, key->unique, data.ptr, data.len, owners);
	}
	enumerator->destroy(enumerator);
}

static void ipsec_agent_proposal_walk_list(
		linked_list_t *list,
		ipsec_agent_proposal_walk_cb cb, void *arg)
{
	enumerator_t *enumerator;
	agent_proposal_t *proposal;

	if (!list || !cb)
		return;

	enumerator = list->create_enumerator(list);
	while (enumerator->enumerate(enumerator, &proposal))
	{
		struct ipsec_agent_proposal_info info = {0};
		enumerator_t *transform_enum;
		const void *key;
		agent_alg_t *alg;

		if (!proposal)
			continue;

		info.number = proposal->number;
		if (proposal->transforms)
		{
			transform_enum = proposal->transforms->create_enumerator(
					proposal->transforms);
			while (transform_enum->enumerate(transform_enum, &key, &alg))
			{
				if (!alg)
					continue;

				switch (alg->type)
				{
					case INTEGRITY_ALGORITHM:
						info.auth = alg->name;
						break;
					case ENCRYPTION_ALGORITHM:
						info.enc = alg->name;
						break;
					case KEY_EXCHANGE_METHOD:
						info.ke = alg->name;
						break;
					default:
						break;
				}
			}
			transform_enum->destroy(transform_enum);
		}

		cb(arg, &info);
	}
	enumerator->destroy(enumerator);
}

void ipsec_agent_ike_proposal_walk(
		ipsec_agent_proposal_walk_cb cb, void *arg)
{
	ipsec_agent_proposal_walk_list(ike_proposal_list, cb, arg);
}

void ipsec_agent_ipsec_proposal_walk(
		ipsec_agent_proposal_walk_cb cb, void *arg)
{
	ipsec_agent_proposal_walk_list(ipsec_proposal_list, cb, arg);
}

static unsigned int ipsec_agent_peer_get_auth_class(auth_cfg_t *auth)
{
	void *value;

	if (!auth)
		return 0;

	value = auth->get(auth, AUTH_RULE_AUTH_CLASS);
	return (unsigned int)(uintptr_t)value;
}

static void ipsec_agent_peer_get_identity(auth_cfg_t *auth,
                                          char *buf, size_t len)
{
	identification_t *id;

	if (!buf || len == 0)
		return;

	buf[0] = '\0';
	if (!auth)
		return;

	id = auth->get(auth, AUTH_RULE_IDENTITY);
	if (id)
		snprintf(buf, len, "%Y", id);
}

void ipsec_agent_peer_walk(ipsec_agent_peer_walk_cb cb, void *arg)
{
	enumerator_t *enumerator;
	char *name;
	agent_peer_t *peer;

	if (!cb || !conns)
		return;

	enumerator = conns->create_enumerator(conns);
	while (enumerator->enumerate(enumerator, &name, &peer))
	{
		struct ipsec_agent_peer_info info = {0};
		char local_id[512] = {0};
		char remote_id[512] = {0};

		if (!peer)
			continue;

		info.name = peer->name;
		info.local_addr = peer->local_addr;
		info.remote_addr = peer->remote_addr;
		info.version = peer->version;
		info.aggressive = peer->aggressive;
		info.rekey_time = peer->rekey_time;
		info.ike_proposal_number =
			peer->proposal ? peer->proposal->number : 0;
		info.local_auth = ipsec_agent_peer_get_auth_class(peer->local);
		info.remote_auth = ipsec_agent_peer_get_auth_class(peer->remote);
		ipsec_agent_peer_get_identity(peer->local, local_id,
					      sizeof(local_id));
		ipsec_agent_peer_get_identity(peer->remote, remote_id,
					      sizeof(remote_id));
		info.local_id = local_id[0] ? local_id : NULL;
		info.remote_id = remote_id[0] ? remote_id : NULL;

		cb(arg, peer, &info);
	}
	enumerator->destroy(enumerator);
}

void ipsec_agent_peer_child_walk(void *peer_handle,
                                 ipsec_agent_child_walk_cb cb, void *arg)
{
	agent_peer_t *peer = peer_handle;
	enumerator_t *enumerator;
	char *name;
	agent_child_t *child;

	if (!peer || !peer->childrens || !cb)
		return;

	enumerator = peer->childrens->create_enumerator(peer->childrens);
	while (enumerator->enumerate(enumerator, &name, &child))
	{
		struct ipsec_agent_child_info info = {0};

		if (!child)
			continue;

		info.name = child->name;
		info.start_action = child->start_action;
		info.mode = child->mode;
		info.proposal_number =
			child->proposal ? child->proposal->number : 0;
		info.local_ts = child->local_ts;
		info.remote_ts = child->remote_ts;

		cb(arg, &info);
	}
	enumerator->destroy(enumerator);
}

void *ipsec_agent_ike_proposal_create(int number)
{
	return agent_ike_proposal_create(number);
}

void *ipsec_agent_ike_proposal_find(int number)
{
	return agent_ike_proposal_find(number);
}

bool ipsec_agent_proposal_set_string(void *handle, const char *proposal_str)
{
	return agent_proposal_set_string(handle, (char *)proposal_str);
}

bool ipsec_agent_ike_proposal_destroy(int number)
{
	return agent_ike_proposal_destroy(number);
}

void *ipsec_agent_ipsec_proposal_create(int number)
{
	return agent_ipsec_proposal_create(number);
}

void *ipsec_agent_ipsec_proposal_find(int number)
{
	return agent_ipsec_proposal_find(number);
}

bool ipsec_agent_ipsec_proposal_set_string(void *handle,
                                           const char *proposal_str)
{
	if (!handle)
		return false;

	return agent_proposal_set_string(handle, (char *)proposal_str);
}

bool ipsec_agent_ipsec_proposal_clear_ke(void *handle)
{
	/*
	 * TODO: ipsecConfig.h currently does not provide an interface to
	 * remove a key-exchange transform from a proposal.
	 */
	if (!handle)
		return false;

	return true;
}

bool ipsec_agent_ipsec_proposal_destroy(int number)
{
	return agent_ipsec_proposal_destroy(number);
}

void *ipsec_agent_peer_create(const char *name)
{
	return agent_peer_create(name);
}

void *ipsec_agent_peer_find(const char *name)
{
	if (!name || !conns)
		return NULL;

	return conns->get(conns, name);
}

bool ipsec_agent_peer_destroy(void *peer, const char *name)
{
	if (!name)
		return false;

	return agent_peer_destroy(peer, name);
}

bool ipsec_agent_vici_req_load_conn(void *peer, FILE *out)
{
	vici_req_t *req;
	vici_res_t *res;

	if (!peer)
	{
		if (out)
			fprintf(out, "IKE peer is not configured\n");
		return false;
	}

	req = agent_vici_req_load_conn(peer);
	if (!req)
	{
		if (out)
			fprintf(out, "Failed to create load-conn request\n");
		return false;
	}

	res = vici_submit(req, vici_conn);
	if (!res)
	{
		if (out)
			fprintf(out, "Failed to submit load-conn request\n");
		return false;
	}

	if (out)
		vici_dump(res, (char *)"load conn", 1, out);
	vici_free_res(res);
	return true;
}

bool ipsec_agent_vici_req_unload_conn(void *peer, FILE *out)
{
	agent_peer_t *agent = peer;
	vici_req_t *req;
	vici_res_t *res;

	if (!agent || !agent->name)
	{
		if (out)
			fprintf(out, "IKE peer is not configured\n");
		return false;
	}

	req = agent_vici_req_unload_conn(agent->name);
	if (!req)
	{
		if (out)
			fprintf(out, "Failed to create unload-conn request\n");
		return false;
	}

	res = vici_submit(req, vici_conn);
	if (!res)
	{
		if (out)
			fprintf(out, "Failed to submit unload-conn request\n");
		return false;
	}

	if (out)
		vici_dump(res, (char *)"unload conn", 1, out);
	vici_free_res(res);
	return true;
}

bool ipsec_agent_vici_req_load_shared_key(void *shared_key, FILE *out)
{
	agent_shared_key_t *key = shared_key;
	vici_req_t *req;
	vici_res_t *res;

	if (!key || !key->shared_key)
	{
		if (out)
			fprintf(out, "IKE shared key is not configured\n");
		return false;
	}

	req = agent_vici_req_load_shared_key(key);
	if (!req)
	{
		if (out)
			fprintf(out, "Failed to create load-shared request\n");
		return false;
	}

	res = vici_submit(req, vici_conn);
	if (!res)
	{
		if (out)
			fprintf(out, "Failed to submit load-shared request\n");
		return false;
	}

	if (out)
		vici_dump(res, (char *)"load shared key", 1, out);
	vici_free_res(res);
	return true;
}

bool ipsec_agent_vici_req_unload_shared_key(void *shared_key, FILE *out)
{
	agent_shared_key_t *key = shared_key;
	vici_req_t *req;
	vici_res_t *res;

	if (!key || !key->shared_key)
	{
		if (out)
			fprintf(out, "IKE shared key is not configured\n");
		return false;
	}

	req = agent_vici_req_unload_shared_key(key);
	if (!req)
	{
		if (out)
			fprintf(out, "Failed to create unload-shared request\n");
		return false;
	}

	res = vici_submit(req, vici_conn);
	if (!res)
	{
		if (out)
			fprintf(out, "Failed to submit unload-shared request\n");
		return false;
	}

	if (out)
		vici_dump(res, (char *)"unload shared key", 1, out);
	vici_free_res(res);
	return true;
}

bool ipsec_agent_peer_set_ike_version(void *peer, unsigned int version)
{
	return agent_peer_set_ike_version(peer, version);
}

bool ipsec_agent_peer_set_ike_proposal_number(void *peer, unsigned int number)
{
	return agent_peer_set_ike_proposal_number(peer, number);
}

bool ipsec_agent_peer_set_local_addr(void *peer, const char *addr)
{
	return agent_peer_set_local_addr(peer, addr);
}

bool ipsec_agent_peer_set_remote_addr(void *peer, const char *addr)
{
	return agent_peer_set_remote_addr(peer, addr);
}

bool ipsec_agent_peer_set_local_auth(void *peer, unsigned int type)
{
	return agent_peer_set_local_auth(peer, type);
}

bool ipsec_agent_peer_set_remote_auth(void *peer, unsigned int type)
{
	return agent_peer_set_remote_auth(peer, type);
}

bool ipsec_agent_peer_set_local_id(void *peer, const char *id)
{
	return agent_peer_set_local_id(peer, (char *)id);
}

bool ipsec_agent_peer_set_remote_id(void *peer, const char *id)
{
	return agent_peer_set_remote_id(peer, (char *)id);
}

bool ipsec_agent_peer_set_aggressive(void *peer, bool aggressive)
{
	return agent_peer_set_aggressive(peer, aggressive);
}

bool ipsec_agent_peer_set_ike_rekey(void *peer, uint64_t rekey)
{
	return agent_peer_set_ike_rekey(peer, rekey);
}

void *ipsec_agent_peer_child_create(void *peer, const char *name)
{
	return agent_peer_child_create(peer, name);
}

bool ipsec_agent_peer_child_destroy(void *peer, const char *name)
{
	agent_peer_t *agent = peer;
	agent_child_t *child;

	if (!agent || !name || !agent->childrens)
		return false;

	child = agent->childrens->get(agent->childrens, name);
	if (!child)
		return false;

	return agent_child_destroy(child, name);
}

bool ipsec_agent_peer_child_set_start_action(void *child, unsigned int action)
{
	if (!child)
		return false;

	return agent_child_set_start_action(child, (enum action_t)action);
}

bool ipsec_agent_peer_child_set_ipsec_mode(void *child, unsigned int mode)
{
	if (!child)
		return false;

	return agent_child_set_ipsec_mode(child, (ipsec_mode_t)mode);
}

bool ipsec_agent_peer_child_set_proposal_number(void *child,
                                                unsigned int number)
{
	if (!child)
		return false;

	return agent_child_set_proposal_number(child, (uint8_t)number);
}

bool ipsec_agent_peer_child_set_local_ts(void *child, const char *local_ts)
{
	if (!child)
		return false;

	return agent_child_set_local_ts(child, (char *)local_ts);
}

bool ipsec_agent_peer_child_set_remote_ts(void *child, const char *remote_ts)
{
	if (!child)
		return false;

	return agent_child_set_remote_ts(child, (char *)remote_ts);
}