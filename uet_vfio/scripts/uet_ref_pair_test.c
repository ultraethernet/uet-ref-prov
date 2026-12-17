// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2026 Broadcom. All rights reserved. The term Broadcom
 * refers to Broadcom Inc. and/or its subsidiaries.
 */

/*
 * Two guests, both ends ours.
 *
 * One side posts a receive and waits; the other sends. Both run this
 * program, both drive the uet_ref provider against a libvfio-user device
 * model, and the two device models sit on opposite ends of a veth pair.
 * Nothing here belongs to the reference application, so nothing depends on
 * its scripted exchange.
 *
 *   receiver:  pairtest recv <peer-ip>
 *   sender:    pairtest send <peer-ip>
 *
 * Both sides use the same job, the same Resource Index and relative
 * addressing, which is what makes them each other's peer.
 *
 *   gcc -O2 -Wall -o pairtest uet_ref_pair_test.c \
 *       -I<build>/include -L<build>/lib -libverbs
 */

#include <errno.h>
#include <stdbool.h>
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
/*
 * Large enough that the region needs a two-level page list, and the
 * message is placed to straddle the boundary between two directories.
 *
 * The driver describes a region with a flat array of page addresses while
 * that array fits in a page - 512 pages, 2 MiB - and with a root of
 * directories above that. Registering a large region proves the list was
 * built; only a transfer through one proves it is walked correctly, and a
 * transfer that stays inside a single directory would not exercise the
 * arithmetic that picks the directory.
 */
#define BUF_LEN		(8 * 1024 * 1024)
#define PER_DIR_BYTES	(512 * 4096)		/* one directory's worth */
#define MSG_OFF		(PER_DIR_BYTES - 8192)	/* so the message crosses it */
/*
 * Deliberately neither a page multiple nor page aligned in length, and
 * spanning several pages.
 *
 * This is what proves the page list describes the buffer. The device walks
 * a list of pages the kernel pinned, and a list that is transposed, off by
 * an entry, or missing the page offset still delivers a message that
 * arrives - it just arrives wrong, in a way a single-page transfer of one
 * repeated byte cannot show. The payload below differs per page for the
 * same reason.
 */
#define MSG_LEN		(16 * 1024 + 137)
#define JOB_ID		1		/* UET_DEF_JOB_ID */
#define ADDR_INDEX	3
#define RESOURCE_INDEX	15		/* UET_ADDR_DEF_INDEX */
#define PID_ON_FEP	0
#define INITIATOR_ID	16		/* UET_ADDR_DEF_INITIATOR_ID */

/* a byte that depends on which page it is in, and where in that page */
static unsigned char pattern_at(size_t i)
{
	return (unsigned char)(((i / 4096) * 31 + i) & 0xff);
}

static int parse_v4(const char *s, uint8_t out[4])
{
	unsigned a, b, c, d;

	if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
		return -1;

	out[0] = a; out[1] = b; out[2] = c; out[3] = d;

	return 0;
}

int main(int argc, char **argv)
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
	uint8_t peer[4];
	char *buf = NULL;
	bool sender;
	int num = 0, rc = 1, n, spins;

	if ((argc != 3) ||
	    (strcmp(argv[1], "send") && strcmp(argv[1], "recv")) ||
	    parse_v4(argv[2], peer)) {
		fprintf(stderr, "usage: %s send|recv <peer-ipv4>\n", argv[0]);
		return 1;
	}
	sender = (strcmp(argv[1], "send") == 0);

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
	printf("%s on %s, peer %u.%u.%u.%u\n", sender ? "sender" : "receiver",
	       ibv_get_device_name(list[0]), peer[0], peer[1], peer[2],
	       peer[3]);

	pd = ibv_alloc_pd(ctx);
	buf = aligned_alloc(4096, BUF_LEN);
	if (!pd || !buf) {
		fprintf(stderr, "FAIL: pd/buffer\n");
		goto out_ctx;
	}
	/* the receiver starts blank so a delivered message is visible */
	if (sender) {
		size_t i;

		for (i = 0; i < BUF_LEN; i++)
			buf[i] = (char)pattern_at(i);
	} else {
		memset(buf, 0, BUF_LEN);
	}

	mr = ibv_reg_mr(pd, buf, BUF_LEN,
			IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE);
	if (!mr) {
		fprintf(stderr, "FAIL: ibv_reg_mr: %s\n", strerror(errno));
		goto out_ctx;
	}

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

	/* the peer, at a caller-chosen index in this job's address table */
	memset(&ah_attr, 0, sizeof(ah_attr));
	ah_attr.ah_attr.is_global = 1;
	ah_attr.ah_attr.port_num = 1;
	ah_attr.ah_attr.grh.sgid_index = 0;
	ah_attr.ah_attr.grh.hop_limit = 1;
	ah_attr.ah_attr.grh.flow_label = INITIATOR_ID;
	memcpy(&ah_attr.ah_attr.grh.dgid.raw[12], peer, 4);
	/* relative addressing: the absolute bit stays clear */
	ah_attr.remote_qpn = (RESOURCE_INDEX << 12) | PID_ON_FEP;

	if (ibv_insert_addr(job, &ah_attr, ADDR_INDEX)) {
		fprintf(stderr, "FAIL: ibv_insert_addr: %s\n", strerror(errno));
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
	attr.comp_mask = IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_SRC_ID |
			 IBV_QP_INIT_ATTR_SEND_OPS_FLAGS |
			 IBV_QP_INIT_ATTR_CREATE_FLAGS | IBV_QP_INIT_ATTR_JKEY;
	attr.src_id = INITIATOR_ID;
	attr.job_key = jkey;
	attr.create_flags = IBV_QP_CREATE_SOURCE_QPN;
	attr.source_qpn = (RESOURCE_INDEX << 12) | PID_ON_FEP;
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

	/* RI-restricted by default, so it reaches the network via attach */
	if (ibv_attach_mr(qp, mr)) {
		fprintf(stderr, "FAIL: ibv_attach_mr: %s\n", strerror(errno));
		goto out_ctx;
	}
	printf("queue pair 0x%08x ready\n", qp->qp_num);

	if (!sender) {
		struct ibv_recv_wr rwr, *rbad = NULL;
		struct ibv_sge rsge;

		memset(&rsge, 0, sizeof(rsge));
		rsge.addr = (uintptr_t)(buf + MSG_OFF);
		rsge.length = MSG_LEN;
		rsge.lkey = mr->lkey;

		memset(&rwr, 0, sizeof(rwr));
		rwr.wr_id = 0xbeef;
		rwr.sg_list = &rsge;
		rwr.num_sge = 1;

		if (ibv_post_recv(qp, &rwr, &rbad)) {
			fprintf(stderr, "FAIL: ibv_post_recv: %s\n",
				strerror(errno));
			goto out_ctx;
		}
		printf("receive posted, waiting\n");
	} else {
		ibv_wr_start(qpx = ibv_qp_to_qp_ex(qp));
		qpx->wr_id = 0xc0ffee;
		qpx->wr_flags = IBV_SEND_SIGNALED;
		ibv_wr_send(qpx);
		ibv_wr_set_sge(qpx, mr->lkey, (uintptr_t)(buf + MSG_OFF),
			       MSG_LEN);
		ibv_wr_set_ru_addr(qpx, NULL, ADDR_INDEX);
		ibv_wr_set_job_key(qpx, jkey->jkey);

		n = ibv_wr_complete(qpx);
		if (n) {
			fprintf(stderr, "FAIL: ibv_wr_complete: %s\n",
				strerror(n));
			goto out_ctx;
		}
		printf("send posted\n");
	}

	for (spins = 0, n = 0; spins < 60000 && n == 0; spins++) {
		n = ibv_poll_cq(cq, 1, &wc);
		if (n < 0) {
			fprintf(stderr, "FAIL: ibv_poll_cq: %d\n", n);
			goto out_ctx;
		}
		if (n == 0)
			usleep(1000);
	}

	if (n == 0) {
		fprintf(stderr, "FAIL: no completion within 60s\n");
		goto out_ctx;
	}

	printf("completion: wr_id 0x%llx status %s byte_len %u\n",
	       (unsigned long long)wc.wr_id, ibv_wc_status_str(wc.status),
	       wc.byte_len);

	if (wc.status != IBV_WC_SUCCESS)
		goto out_ctx;

	/*
	 * The receiver checks the bytes. A completion proves a message
	 * arrived; only the contents prove it is the one that was sent.
	 */
	if (!sender) {
		size_t i, bad = 0, first_bad = 0;

		if (wc.byte_len != MSG_LEN) {
			fprintf(stderr, "FAIL: byte_len %u, expected %d\n",
				wc.byte_len, MSG_LEN);
			goto out_ctx;
		}

		for (i = 0; i < MSG_LEN; i++) {
			size_t at = MSG_OFF + i;

			if ((unsigned char)buf[at] == pattern_at(at))
				continue;
			if (!bad)
				first_bad = at;
			bad++;
		}

		if (bad) {
			fprintf(stderr,
				"FAIL: %zu of %d bytes wrong, first at %zu "
				"(page %zu, offset %zu): got 0x%02x want 0x%02x\n",
				bad, MSG_LEN, first_bad, first_bad / 4096,
				first_bad % 4096,
				(unsigned char)buf[first_bad],
				pattern_at(first_bad));
			goto out_ctx;
		}

		/* nothing outside the message may have been touched */
		for (i = 0; i < BUF_LEN; i++) {
			if ((i >= MSG_OFF) && (i < (size_t)MSG_OFF + MSG_LEN))
				continue;
			if (buf[i] == 0)
				continue;
			fprintf(stderr,
				"FAIL: byte %zu outside the message was written\n",
				i);
			goto out_ctx;
		}

		printf("payload verified: %d bytes at offset %d, across %d "
		       "pages and a page-directory boundary; nothing else "
		       "written\n", MSG_LEN, MSG_OFF, (MSG_LEN + 4095) / 4096);
	}

	rc = 0;
	printf("\nPASS: %s\n", sender ? "sent" : "received and verified");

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
