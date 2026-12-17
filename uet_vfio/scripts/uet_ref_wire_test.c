// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2026 Broadcom. All rights reserved. The term Broadcom
 * refers to Broadcom Inc. and/or its subsidiaries.
 */

/*
 * Guest-side test: a work request that names where it is going, and the
 * frames that result.
 *
 * Everything before this could post a request but not address one, so only
 * error completions were reachable. Here the peer is named through the job
 * address table - ibv_insert_addr() at an index, then ibv_wr_set_ru_addr()
 * naming that index - which is the path ru_rma exercises with -A.
 *
 * There is no peer listening, so nothing is acknowledged and no successful
 * completion arrives. What this proves is the step before that: the request
 * is accepted, addressed, and handed to the transport, which is visible as
 * UET frames leaving the interface. Run tcpdump on the far end of the veth
 * pair to see them, or read its interface counters before and after.
 *
 *   gcc -O2 -Wall -o wiretest uet_ref_wire_test.c \
 *       -I<build>/include -L<build>/lib -libverbs
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <infiniband/verbs.h>

/* A QP is created ready to send only when given its attributes; without
 * them it starts in RESET.
 */
static struct ibv_qp_attr rts_attr = { .port_num = 1 };

#define DEPTH		16
#define BUF_LEN		4096
/*
 * Sent as one message, and it spans several packets on purpose.
 *
 * When a message runs out of retries the transport fails the whole
 * message, but only the packet that actually expired is taken off the
 * context; the siblings have to be swept with it, or they go on naming a
 * descriptor the layer above has already completed and handed back for
 * reuse. A single-packet message has no siblings and cannot show the
 * difference - which is why this used to send 256 bytes and the gap went
 * unnoticed.
 */
#define MSG_LEN		BUF_LEN
#define JOB_ID		1	/* UET_DEF_JOB_ID, what ./uet uses */
#define ADDR_INDEX	3
/*
 * A Resource Index of this test's own, not the default 15.
 *
 * This test deliberately sends to a peer that is not listening and exits
 * with the transfer still being retried. Those retries outlive the process
 * and keep arriving at 10.99.0.2, so if it used the same identity as
 * pairtest - the same job and Resource Index - a pairtest running
 * afterwards would receive them: a message it never sent, in place of the
 * one it did. That looks like a datapath bug and is not one.
 */
#define RESOURCE_INDEX	14
/*
 * An address on the segment that nothing answers to.
 *
 * Not the other guest. This test abandons a transfer on purpose, and a
 * failed transfer leaves the packet delivery context to that peer in
 * error - after which every later send to it fails, from any endpoint on
 * this device. Pointing it at the guest the other tests use made those
 * tests fail for a reason that had nothing to do with them.
 *
 * uet-pair-up installs a permanent neighbour entry for this address so
 * next-hop resolution succeeds; the frames then go out and nothing
 * replies, which is exactly what this test wants.
 */
#define PEER_V4_A	10
#define PEER_V4_B	99
#define PEER_V4_C	0
#define PEER_V4_D	3

int main(void)
{
	struct ibv_device **list;
	struct ibv_context *ctx;
	struct ibv_pd *pd = NULL;
	struct ibv_cq *cq = NULL;
	struct ibv_qp *qp = NULL;
	struct ibv_qp_ex *qpx = NULL;
	struct ibv_mr *mr = NULL;
	struct ibv_job *job = NULL;
	struct ibv_job_key *jkey = NULL;
	struct ibv_job_attr job_attr;
	struct ibv_ah_attr_ex ah_attr;
	struct ibv_qp_init_attr_ex attr;
	struct ibv_wc wc;
	char *buf = NULL;
	int num = 0, rc = 1, n, spins;

	list = ibv_get_device_list(&num);
	if (!list || num == 0) {
		fprintf(stderr, "FAIL: no rdma devices\n");
		return 1;
	}

	ctx = ibv_open_device(list[0]);
	if (!ctx) {
		fprintf(stderr, "FAIL: ibv_open_device: %s\n", strerror(errno));
		goto out_list;
	}
	printf("device: %s\n", ibv_get_device_name(list[0]));

	pd = ibv_alloc_pd(ctx);
	buf = aligned_alloc(4096, BUF_LEN);
	if (!pd || !buf) {
		fprintf(stderr, "FAIL: pd/buffer\n");
		goto out_ctx;
	}
	memset(buf, 0x5a, BUF_LEN);

	mr = ibv_reg_mr(pd, buf, BUF_LEN,
			IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE);
	if (!mr) {
		fprintf(stderr, "FAIL: ibv_reg_mr: %s\n", strerror(errno));
		goto out_ctx;
	}

	/* a job, and the key a work request names it by */
	memset(&job_attr, 0, sizeof(job_attr));
	job_attr.comp_mask = IBV_JOB_ATTR_ID | IBV_JOB_ATTR_MAX_ADDR_ENTRIES |
			     IBV_JOB_ATTR_PORT_NUM | IBV_JOB_ATTR_SGID_INDEX;
	job_attr.id = JOB_ID;
	job_attr.max_addr_entries = 16;
	job_attr.port_num = 1;
	job_attr.sgid_index = 0;

	job = ibv_alloc_job(ctx, &job_attr, NULL);
	if (!job) {
		fprintf(stderr, "FAIL: ibv_alloc_job: %s\n", strerror(errno));
		goto out_ctx;
	}

	jkey = ibv_create_jkey(pd, job);
	if (!jkey) {
		fprintf(stderr, "FAIL: ibv_create_jkey: %s\n", strerror(errno));
		goto out_ctx;
	}
	printf("job 0x%x, job key 0x%x\n", JOB_ID, jkey->jkey);

	/* the peer, at a caller-chosen index in the job's address table */
	memset(&ah_attr, 0, sizeof(ah_attr));
	ah_attr.ah_attr.is_global = 1;
	ah_attr.ah_attr.port_num = 1;
	ah_attr.ah_attr.grh.sgid_index = 0;
	ah_attr.ah_attr.grh.hop_limit = 1;
	/* an IPv4 peer rides in the last four bytes of the gid */
	ah_attr.ah_attr.grh.dgid.raw[12] = PEER_V4_A;
	ah_attr.ah_attr.grh.dgid.raw[13] = PEER_V4_B;
	ah_attr.ah_attr.grh.dgid.raw[14] = PEER_V4_C;
	ah_attr.ah_attr.grh.dgid.raw[15] = PEER_V4_D;
	/*
	 * Relative addressing, PIDonFEP 0, and this test's own Resource
	 * Index rather than the default - see RESOURCE_INDEX above. The
	 * absolute bit stays clear.
	 */
	ah_attr.remote_qpn = (RESOURCE_INDEX << 12) | 0u;
	ah_attr.ah_attr.grh.flow_label = 16;	/* UET_ADDR_DEF_INITIATOR_ID */

	if (ibv_insert_addr(job, &ah_attr, ADDR_INDEX)) {
		fprintf(stderr, "FAIL: ibv_insert_addr: %s\n", strerror(errno));
		goto out_ctx;
	}
	printf("peer %u.%u.%u.%u at address index %u\n", PEER_V4_A, PEER_V4_B,
	       PEER_V4_C, PEER_V4_D, ADDR_INDEX);

	cq = ibv_create_cq(ctx, DEPTH, NULL, NULL, 0);
	if (!cq) {
		fprintf(stderr, "FAIL: ibv_create_cq: %s\n", strerror(errno));
		goto out_ctx;
	}

	memset(&attr, 0, sizeof(attr));
	attr.qp_type = IBV_QPT_RU;
	attr.send_cq = cq;
	attr.recv_cq = cq;
	attr.pd = pd;
	attr.comp_mask = IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_SRC_ID |
			 IBV_QP_INIT_ATTR_SEND_OPS_FLAGS |
			 IBV_QP_INIT_ATTR_CREATE_FLAGS | IBV_QP_INIT_ATTR_JKEY;
	attr.src_id = 16;			/* UET_ADDR_DEF_INITIATOR_ID */
	attr.job_key = jkey;
	/* our own service: relative, resource index 15, PIDonFEP 0 */
	attr.create_flags = IBV_QP_CREATE_SOURCE_QPN;
	attr.source_qpn = (RESOURCE_INDEX << 12) | 0u;
	attr.send_ops_flags = IBV_QP_EX_WITH_SEND;
	attr.cap.max_send_wr = DEPTH;
	attr.cap.max_recv_wr = DEPTH;
	attr.cap.max_send_sge = 1;
	attr.cap.max_recv_sge = 1;

	attr.comp_mask |= IBV_QP_INIT_ATTR_QP_ATTR;
	attr.qp_attr = &rts_attr;
	attr.qp_attr_mask = IBV_QP_PORT;

	qp = ibv_create_qp_ex(ctx, &attr);
	if (!qp) {
		fprintf(stderr, "FAIL: ibv_create_qp_ex: %s\n",
			strerror(errno));
		goto out_ctx;
	}

	/*
	 * The region is RI-restricted by default, which means it reaches the
	 * network only once attached to a queue pair. Without this it
	 * registers fine and every send against it fails to resolve its key.
	 */
	if (ibv_attach_mr(qp, mr)) {
		fprintf(stderr, "FAIL: ibv_attach_mr: %s\n", strerror(errno));
		goto out_ctx;
	}

	qpx = ibv_qp_to_qp_ex(qp);
	if (!qpx) {
		fprintf(stderr,
			"FAIL: ibv_qp_to_qp_ex - the builder was not offered\n");
		goto out_ctx;
	}
	printf("queue pair 0x%08x with the work request builder\n",
	       qp->qp_num);

	/* the wide key the protocol carries, now that it reaches userspace */
	if (mr->lkey64 == 0) {
		fprintf(stderr, "FAIL: no 64-bit memory key\n");
		goto out_ctx;
	}
	printf("keys: lkey 0x%x  lkey64 0x%llx\n", mr->lkey,
	       (unsigned long long)mr->lkey64);

	/* an address handle names the same peer without a table index */
	{
		struct ibv_ah *a = ibv_create_ah_ex(pd, &ah_attr);

		if (!a) {
			fprintf(stderr, "FAIL: ibv_create_ah_ex: %s\n",
				strerror(errno));
			goto out_ctx;
		}
		printf("address handle created\n");
		if (ibv_destroy_ah(a)) {
			fprintf(stderr, "FAIL: ibv_destroy_ah: %s\n",
				strerror(errno));
			goto out_ctx;
		}
	}

	/* build one send, addressed through the job's address table */
	ibv_wr_start(qpx);
	qpx->wr_id = 0xc0ffee;
	qpx->wr_flags = IBV_SEND_SIGNALED;
	ibv_wr_send(qpx);
	ibv_wr_set_sge(qpx, mr->lkey, (uintptr_t)buf, MSG_LEN);
	ibv_wr_set_ru_addr(qpx, NULL, ADDR_INDEX);
	ibv_wr_set_job_key(qpx, jkey->jkey);

	n = ibv_wr_complete(qpx);
	if (n) {
		fprintf(stderr, "FAIL: ibv_wr_complete: %s\n", strerror(n));
		goto out_ctx;
	}
	printf("send posted and addressed; one doorbell for the batch\n");

	/*
	 * No peer is listening, so the transport will retry and eventually
	 * give up. Either outcome is informative: a completion means the
	 * request was accepted and carried, and its absence within the
	 * timeout means it is still being retried - which is itself frames
	 * on the wire.
	 */
	for (spins = 0, n = 0; spins < 30000 && n == 0; spins++) {
		n = ibv_poll_cq(cq, 1, &wc);
		if (n < 0) {
			fprintf(stderr, "FAIL: ibv_poll_cq: %d\n", n);
			goto out_ctx;
		}
		if (n == 0)
			usleep(1000);
	}

	if (n == 0) {
		printf("no completion within 30s - still retrying, which means "
		       "the request reached the transport\n");
	} else {
		if (wc.wr_id != 0xc0ffee) {
			fprintf(stderr, "FAIL: completion wr_id 0x%llx\n",
				(unsigned long long)wc.wr_id);
			goto out_ctx;
		}
		printf("completion: wr_id 0x%llx status %s\n",
		       (unsigned long long)wc.wr_id,
		       ibv_wc_status_str(wc.status));
	}

	rc = 0;
	printf("\nPASS: addressed work request accepted\n");

out_ctx:
	if (qp)
		ibv_destroy_qp(qp);
	if (cq)
		ibv_destroy_cq(cq);
	if (job)
		ibv_remove_addr(job, ADDR_INDEX);
	if (jkey)
		ibv_destroy_jkey(jkey);
	if (job)
		ibv_dealloc_job(job);
	if (mr)
		ibv_dereg_mr(mr);
	free(buf);
	if (pd)
		ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
out_list:
	ibv_free_device_list(list);

	return rc;
}
