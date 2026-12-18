#ifndef __IPSEC_CONFIG_H__
#define __IPSEC_CONFIG_H__

#include "libvici.h"
#include <collections/hashtable.h>
#include <crypto/proposal/proposal.h>
#include <ipsec/ipsec_types.h>
#include <credentials/auth_cfg.h>
#include <selectors/traffic_selector.h>
#include <credentials/sets/mem_cred.h>
#include <credentials/certificates/x509.h>

#define AGENT_VICI_URI "unix://""/etc/ipsec.d/run/charon.vici"

enum action_t {
	ACTION_NONE = 0,
	ACTION_TRAP = (1<<0),
	ACTION_START = (1<<1),
};

typedef struct agent_shared_key_t
{
	char *unique;
	linked_list_t *owners;
	shared_key_t *shared_key;
} agent_shared_key_t;

typedef struct agent_peer_t agent_peer_t;

typedef struct agent_alg_t
{
	char name[32];
	transform_type_t type;
	uint16_t alg;
	uint16_t key_size;
} agent_alg_t;

typedef struct agent_proposal_t
{
	uint8_t number;
	hashtable_t *transforms;
	refcount_t refcount;
} agent_proposal_t;

typedef struct agent_child_t
{
	char *name;
	agent_proposal_t *proposal;
	char *local_ts;
	char *remote_ts;
	ipsec_mode_t mode;
	lifetime_cfg_t lifetime;
	enum action_t start_action;
	agent_peer_t *peer;
} agent_child_t;

typedef struct agent_peer_t
{
	char *name;
	char *local_addr;
	char *remote_addr;
	char *bind_interface;
	uint32_t version;
	uint64_t rekey_time;
	hashtable_t *childrens;
	auth_cfg_t *local;
	auth_cfg_t *remote;
	agent_proposal_t *proposal;
	bool aggressive;
} agent_peer_t;

extern linked_list_t *ike_proposal_list, *ipsec_proposal_list;
extern linked_list_t *agent_shared_key_list;
extern hashtable_t *conns;

void agent_proposal_init();
void agent_proposal_deinit();
agent_proposal_t *agent_proposal_create(linked_list_t *list, uint8_t number);
agent_proposal_t *agent_proposal_find(linked_list_t *list, uint8_t number);
agent_proposal_t *agent_proposal_get_ref(linked_list_t *list, uint8_t number);
char *agent_proposal_get_string(agent_proposal_t *proposal, char *buffer, size_t len);
bool agent_proposal_destroy(linked_list_t *list, uint8_t number);

#define agent_ike_proposal_create(number) agent_proposal_create(ike_proposal_list, number)
#define agent_ike_proposal_find(number) agent_proposal_find(ike_proposal_list, number)
#define agent_ike_proposal_get_ref(number) agent_proposal_get_ref(ike_proposal_list, number)
#define agent_ike_proposal_destroy(number) agent_proposal_destroy(ike_proposal_list, number)

#define agent_ipsec_proposal_create(number) agent_proposal_create(ipsec_proposal_list, number)
#define agent_ipsec_proposal_find(number) agent_proposal_find(ipsec_proposal_list, number)
#define agent_ipsec_proposal_get_ref(number) agent_proposal_get_ref(ipsec_proposal_list, number)
#define agent_ipsec_proposal_destroy(number) agent_proposal_destroy(ipsec_proposal_list, number)

bool agent_proposal_set_string(agent_proposal_t *ag_prop, char *proposal_str);
char *agent_proposal_get_string(agent_proposal_t *ag_prop, char *buffer, size_t len);
void agent_proposal_set(agent_proposal_t *ag_prop, char *name, transform_type_t type, uint16_t alg, uint16_t key_size);

void agent_peers_init();
void agent_peers_deinit();
agent_peer_t *agent_peer_create(const char *name);
bool agent_peer_destroy(agent_peer_t *peer, const char *name);
bool agent_peer_set_ike_version(agent_peer_t *peer, uint32_t version);
bool agent_peer_set_ike_proposal(agent_peer_t *peer, agent_proposal_t *proposal);
bool agent_peer_set_ike_proposal_number(agent_peer_t *peer, uint8_t number);
bool agent_peer_set_bind_interface(agent_peer_t *peer, char *interface);
bool agent_peer_set_local_addr(agent_peer_t *peer, const char *addr);
bool agent_peer_set_remote_addr(agent_peer_t *peer, const char *addr);
bool agent_peer_set_local_auth(agent_peer_t *peer, auth_class_t type);
bool agent_peer_set_remote_auth(agent_peer_t *peer, auth_class_t type);
bool agent_peer_set_local_certs(agent_peer_t *peer, char *certs);
bool agent_peer_set_remote_certs(agent_peer_t *peer, char *certs);
bool agent_peer_set_local_cacerts(agent_peer_t *peer, char *cacerts);
bool agent_peer_set_remote_cacerts(agent_peer_t *peer, char *cacerts);
bool agent_peer_set_local_id(agent_peer_t *peer, char *id);
bool agent_peer_set_remote_id(agent_peer_t *peer, char *id);
bool agent_peer_set_aggressive(agent_peer_t *peer, bool aggressive);
bool agent_peer_set_ike_rekey(agent_peer_t *peer, uint64_t rekey);

agent_child_t *agent_peer_child_create(agent_peer_t *peer, const char *name);
bool agent_child_destroy(agent_child_t *child, const char *name);
bool agent_child_set_proposal(agent_child_t *child, agent_proposal_t *proposal);
bool agent_child_set_proposal_number(agent_child_t *child, uint8_t number);
bool agent_child_set_local_ts(agent_child_t *child, char *local_ts);
bool agent_child_set_remote_ts(agent_child_t *child, char *remote_ts);
bool agent_child_set_ipsec_mode(agent_child_t *child, ipsec_mode_t mode);
bool agent_child_set_ipsec_lifetime(agent_child_t *child, lifetime_cfg_t lifetime);
bool agent_child_set_start_action(agent_child_t *child, enum action_t start_action);

void agent_creds_init();
void agent_creds_deinit();

agent_shared_key_t *agent_shared_key_create(char *unique);
agent_shared_key_t *agent_shared_key_find(char *unique);
bool agent_shared_key_set_ike_key(agent_shared_key_t *ask, u_char *key, size_t key_len);
int agent_shared_key_set_owners(agent_shared_key_t *ask, char *owners);
bool agent_shared_key_destory(char *unique);

void agent_ipsec_init();
void agent_ipsec_deinit();

vici_req_t *agent_vici_req_version();
vici_req_t *agent_vici_req_load_conn(agent_peer_t *peer);
vici_req_t *agent_vici_req_unload_conn(char *name);
vici_req_t *agent_vici_req_get_conns(vici_conn_t *conn);
vici_req_t *agent_vici_req_load_shared_key(agent_shared_key_t *shared_key);
vici_req_t *agent_vici_req_unload_shared_key(agent_shared_key_t *shared_key);
vici_req_t *agent_vici_req_load_x509_cert(auth_cfg_t *auth, certificate_type_t type, x509_flag_t flag);
vici_req_t *agent_vici_req_load_private(chunk_t chunk, credential_type_t credtype, int subtype);
vici_req_t *agent_vici_req_unload_private(chunk_t key, credential_type_t credtype, int subtype);
#endif