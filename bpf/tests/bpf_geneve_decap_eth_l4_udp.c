// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define ENABLE_IPV4		1
#define ENABLE_IPV6		1
#define TUNNEL_MODE		1
#define ENCAP_IFINDEX		42
#define ENABLE_BPF_GENEVE	1
#define GENEVE_INNER_PROTOCOL	1 /* GENEVE_INNER_PROTO_ETH */
#define HAVE_DECAP_L4_UDP	1

static __u32 mock_gso_size;

static __always_inline __u32
mock_ctx_gso_size(const struct __sk_buff *ctx __maybe_unused)
{
	return mock_gso_size;
}

#undef ctx_gso_size
#define ctx_gso_size mock_ctx_gso_size

static __u64 decap_adjust_flags;

static __always_inline int
mock_skb_adjust_room(struct __sk_buff *skb, __s32 len_diff, __u32 mode,
		     __u64 flags)
{
	if (len_diff < 0) {
		decap_adjust_flags = flags;
		flags &= ~BPF_F_ADJ_ROOM_DECAP_L4_UDP;
	}
	return skb_adjust_room(skb, len_diff, mode, flags);
}

#undef ctx_adjust_hroom
#define ctx_adjust_hroom mock_skb_adjust_room

#include "lib/bpf_host.h"
#include "lib/ipcache.h"

ASSIGN_CONFIG(__u8, tunnel_protocol, TUNNEL_PROTOCOL_GENEVE)
ASSIGN_CONFIG(__u16, tunnel_port, 6081)
ASSIGN_CONFIG(union v4addr, ipv4_direct_routing, { .be32 = v4_node_two })
ASSIGN_CONFIG(union v6addr, ipv6_direct_routing, { .addr = v6_node_two_addr })
ASSIGN_CONFIG(union macaddr, interface_mac, { .addr = mac_two_addr })

#define SRC_MAC		mac_one
#define DST_MAC		mac_two
#define SRC_IP		v4_pod_one
#define DST_IP		v4_pod_two
#define TUNNEL_SRC_V4	v4_node_one
#define TUNNEL_DST_V4	v4_node_two
#define TEST_VNI	0x456789
#define TEST_SPORT	51515

#define INNER_LEN_V4	(sizeof(struct ethhdr) + sizeof(struct iphdr) + \
			 sizeof(struct tcphdr) + sizeof(default_data))

static __u32 overlay_tail_reached;
static __u32 observed_magic;
static __u32 observed_vni;
static __u8 observed_family;

__declare_tail_in(cilium_calls_bpf_overlay, GENEVE_CALL_FROM_OVERLAY)
int test_from_overlay_receiver(struct __ctx_buff *ctx __maybe_unused)
{
	const struct geneve_metadata *meta = geneve_meta_slot(GENEVE_META_INGRESS);

	overlay_tail_reached = 1;
	if (meta) {
		observed_magic = meta->magic;
		observed_vni = meta->vni;
		observed_family = meta->family;
	}
	return CTX_ACT_OK;
}

static __always_inline void reset_obs(void)
{
	mock_gso_size = 0;
	decap_adjust_flags = 0;
	overlay_tail_reached = 0;
	observed_magic = 0;
	observed_vni = 0;
	observed_family = 0;
}

static __always_inline int build_inner_v4_tcp(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)SRC_MAC, (__u8 *)DST_MAC,
					  SRC_IP, DST_IP,
					  tcp_src_one, tcp_svc_one);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

/* When HAVE_DECAP_L4_UDP == 1, eth mode also natively decapsulates GSO/GRO
 * aggregates over IPv4 and clears UDP tunnel GSO state via DECAP_L4_UDP.
 */
PKTGEN("tc", "geneve_netdev_decap_v4_gso_eth_mode")
int bpf_geneve_netdev_decap_v4_gso_eth_pktgen(struct __ctx_buff *ctx)
{
	return build_inner_v4_tcp(ctx);
}

SETUP("tc", "geneve_netdev_decap_v4_gso_eth_mode")
int bpf_geneve_netdev_decap_v4_gso_eth_setup(struct __ctx_buff *ctx)
{
	int ret;

	reset_obs();
	ret = geneve_encap4(ctx, TUNNEL_SRC_V4, TUNNEL_DST_V4, TEST_VNI,
			    bpf_htons(TEST_SPORT), NULL, 0);
	if (ret < 0)
		return ret;

	mock_gso_size = 100;
	ret = netdev_receive_packet(ctx);
	mock_gso_size = 0;
	return ret;
}

CHECK("tc", "geneve_netdev_decap_v4_gso_eth_mode")
int bpf_geneve_netdev_decap_v4_gso_eth_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct ethhdr *eth;
	struct iphdr *ip4;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;

	assert(*status_code == CTX_ACT_OK);
	assert(overlay_tail_reached == 1);
	assert(observed_magic == GENEVE_META_MAGIC);
	assert(observed_vni == TEST_VNI);
	assert(observed_family == AF_INET);
	assert((decap_adjust_flags & BPF_F_ADJ_ROOM_DECAP_L4_UDP) != 0);

	eth = (void *)status_code + sizeof(*status_code);
	ip4 = (void *)(eth + 1);
	if ((void *)(ip4 + 1) > data_end)
		test_fatal("inner headers out of bounds");
	assert(eth->h_proto == bpf_htons(ETH_P_IP));
	assert(ip4->saddr == SRC_IP);
	assert(ip4->daddr == DST_IP);
	assert((void *)eth + INNER_LEN_V4 == data_end);

	test_finish();
}

/* Same check over IPv6 underlay in eth mode with HAVE_DECAP_L4_UDP == 1. */
PKTGEN("tc", "geneve_netdev_decap_v6_gso_eth_mode")
int bpf_geneve_netdev_decap_v6_gso_eth_pktgen(struct __ctx_buff *ctx)
{
	return build_inner_v4_tcp(ctx);
}

SETUP("tc", "geneve_netdev_decap_v6_gso_eth_mode")
int bpf_geneve_netdev_decap_v6_gso_eth_setup(struct __ctx_buff *ctx)
{
	const union v6addr saddr = { .addr = v6_node_one_addr };
	const union v6addr daddr = { .addr = v6_node_two_addr };
	int ret;

	reset_obs();
	ret = geneve_encap6(ctx, &saddr, &daddr, TEST_VNI,
			    bpf_htons(TEST_SPORT), NULL, 0);
	if (ret < 0)
		return ret;

	mock_gso_size = 100;
	ret = netdev_receive_packet(ctx);
	mock_gso_size = 0;
	return ret;
}

CHECK("tc", "geneve_netdev_decap_v6_gso_eth_mode")
int bpf_geneve_netdev_decap_v6_gso_eth_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct ethhdr *eth;
	struct iphdr *ip4;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;

	assert(*status_code == CTX_ACT_OK);
	assert(overlay_tail_reached == 1);
	assert(observed_magic == GENEVE_META_MAGIC);
	assert(observed_vni == TEST_VNI);
	assert(observed_family == AF_INET6);
	assert((decap_adjust_flags & BPF_F_ADJ_ROOM_DECAP_L4_UDP) != 0);

	eth = (void *)status_code + sizeof(*status_code);
	ip4 = (void *)(eth + 1);
	if ((void *)(ip4 + 1) > data_end)
		test_fatal("inner headers out of bounds");
	assert(eth->h_proto == bpf_htons(ETH_P_IP));
	assert(ip4->saddr == SRC_IP);
	assert(ip4->daddr == DST_IP);
	assert((void *)eth + INNER_LEN_V4 == data_end);

	test_finish();
}
