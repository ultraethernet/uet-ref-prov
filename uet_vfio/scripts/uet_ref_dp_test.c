// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2026 Broadcom. All rights reserved. The term Broadcom
 * refers to Broadcom Inc. and/or its subsidiaries.
 */

/*
 * Guest-side test for the mapped datapath.
 *
 * A work request posted here travels: provider ring (this process's own
 * memory) -> doorbell write into the mapped page -> the device walks the
 * page list the kernel pinned -> a completion written back into the
 * completion ring -> ibv_poll_cq. Every layer is real.
 *
 * There is no peer, so nothing completes successfully. That does not
 * weaken the test: a request naming a key that cannot resolve travels the
 * whole path and comes back carrying the reason, which is what proves the
 * path exists at all. A ring that was never pinned, a doorbell that was
 * never delivered, or a completion never written would all show up as no
 * completion rather than as the wrong one.
 *
 *   gcc -O2 -Wall -o dptest uet_ref_dp_test.c \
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

int main(void)
{
	struct ibv_device **list;
	struct ibv_context *ctx;
	struct ibv_pd *pd = NULL;
	struct ibv_cq *cq = NULL;
	struct ibv_qp *qp = NULL;
	struct ibv_mr *mr = NULL;
	struct ibv_qp_init_attr_ex attr;
	struct ibv_device_attr_ex dattr;
	struct ibv_send_wr wr, *bad = NULL;
	struct ibv_sge sge;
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

	/* the check both reference applications make before anything else */
	memset(&dattr, 0, sizeof(dattr));
	if (ibv_query_device_ex(ctx, NULL, &dattr)) {
		fprintf(stderr, "FAIL: ibv_query_device_ex: %s\n",
			strerror(errno));
		goto out_ctx;
	}
	if (!(dattr.device_cap_flags_ex & IBV_DEVICE_RU)) {
		fprintf(stderr, "FAIL: device does not report IBV_DEVICE_RU\n");
		goto out_ctx;
	}
	printf("caps: RU%s%s%s\n",
	       (dattr.device_cap_flags_ex & IBV_DEVICE_KEY64) ? " KEY64" : "",
	       (dattr.device_cap_flags_ex & IBV_DEVICE_IMM64) ? " IMM64" : "",
	       (dattr.device_cap_flags_ex & IBV_DEVICE_USER_RKEY) ?
		       " USER_RKEY" : "");

	pd = ibv_alloc_pd(ctx);
	buf = aligned_alloc(4096, BUF_LEN);
	if (!pd || !buf) {
		fprintf(stderr, "FAIL: pd/buffer\n");
		goto out_ctx;
	}
	memset(buf, 0xa5, BUF_LEN);

	mr = ibv_reg_mr(pd, buf, BUF_LEN, IBV_ACCESS_LOCAL_WRITE);
	if (!mr) {
		fprintf(stderr, "FAIL: ibv_reg_mr: %s\n", strerror(errno));
		goto out_ctx;
	}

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
	attr.comp_mask = IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_SRC_ID;
	attr.src_id = 0x5150;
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
	printf("queue pair 0x%08x, rings pinned by the kernel\n", qp->qp_num);

	/*
	 * A send naming a key that does not resolve. The device cannot
	 * satisfy it, which is the point: the completion it returns is what
	 * proves the descriptor arrived.
	 */
	memset(&sge, 0, sizeof(sge));
	sge.addr = (uintptr_t)buf;
	sge.length = 64;
	sge.lkey = 0xdeadbeef;

	memset(&wr, 0, sizeof(wr));
	wr.wr_id = 0xfeed;
	wr.opcode = IBV_WR_SEND;
	wr.send_flags = IBV_SEND_SIGNALED;
	wr.sg_list = &sge;
	wr.num_sge = 1;

	if (ibv_post_send(qp, &wr, &bad)) {
		fprintf(stderr, "FAIL: ibv_post_send: %s\n", strerror(errno));
		goto out_ctx;
	}
	printf("work request posted; doorbell rung\n");

	for (spins = 0, n = 0; spins < 3000 && n == 0; spins++) {
		n = ibv_poll_cq(cq, 1, &wc);
		if (n < 0) {
			fprintf(stderr, "FAIL: ibv_poll_cq: %d\n", n);
			goto out_ctx;
		}
		if (n == 0)
			usleep(1000);
	}

	if (n == 0) {
		fprintf(stderr,
			"FAIL: no completion - the request never reached the "
			"device, or the completion never came back\n");
		goto out_ctx;
	}

	if (wc.wr_id != 0xfeed) {
		fprintf(stderr, "FAIL: completion carries wr_id 0x%llx\n",
			(unsigned long long)wc.wr_id);
		goto out_ctx;
	}

	if (wc.status == IBV_WC_SUCCESS) {
		fprintf(stderr,
			"FAIL: a send with an unresolvable key succeeded\n");
		goto out_ctx;
	}

	printf("completion: wr_id 0x%llx status %s\n",
	       (unsigned long long)wc.wr_id, ibv_wc_status_str(wc.status));

	rc = 0;
	printf("\nPASS: mapped rings, doorbell, completion\n");

out_ctx:
	if (qp)
		ibv_destroy_qp(qp);
	if (cq)
		ibv_destroy_cq(cq);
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
