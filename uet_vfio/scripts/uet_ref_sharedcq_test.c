// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2026 Broadcom. All rights reserved. The term Broadcom
 * refers to Broadcom Inc. and/or its subsidiaries.
 */

/*
 * One completion queue, two queue pairs.
 *
 * Every other test here gives each queue pair a completion queue of its
 * own, which is the easy case and hides two different things.
 *
 * The first is attribution. A completion carries the queue pair it belongs
 * to, and with one queue pair per completion queue that field can be wrong
 * in any way at all without a test noticing, because there is only one
 * answer it could have. Here there are two, alternating.
 *
 * The second is the ring consumer, and it has teeth. The device consumes
 * send and receive entries on its own thread, so the provider cannot know
 * a slot is free again until a completion tells it - each one carries how
 * far the device has got through the ring it came from. Credit that to the
 * wrong queue pair and nothing fails immediately: one queue pair's ring
 * appears never to drain and the other appears to drain twice as fast. It
 * only shows up once enough requests have been posted to go right round,
 * which is why this runs well past the queue depth rather than a few
 * times.
 *
 * Both sides run this, same as pairtest:
 *
 *   receiver:  sharedcqtest recv <peer-ip>
 *   sender:    sharedcqtest send <peer-ip>
 *
 *   gcc -O2 -Wall -o sharedcqtest uet_ref_sharedcq_test.c \
 *       -I<build>/include -L<build>/lib -libverbs
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <time.h>

#include <infiniband/verbs.h>

/* A QP is created ready to send only when given its attributes; without
 * them it starts in RESET.
 */
static struct ibv_qp_attr rts_attr = { .port_num = 1 };

#define DEPTH		16
/*
 * Comfortably more than the queue depth, so the rings wrap several times.
 * A consumer credited to the wrong queue pair survives one lap and not
 * three.
 */
#define ROUNDS		48
#define MSG_LEN		512
#define BUF_LEN		(64 * 1024)
#define JOB_ID		1		/* UET_DEF_JOB_ID */
#define PID_ON_FEP	0
#define INITIATOR_ID	16		/* UET_ADDR_DEF_INITIATOR_ID */

/*
 * Two Resource Indices of this test's own, and the address table entries
 * that reach them. Distinct from pairtest's 15 and wiretest's 14: a test
 * that shares an identity with another receives the other's stragglers.
 */
#define RI_A		20
#define RI_B		21
#define ADDR_A		5
#define ADDR_B		6

#define NQP		2
/*
 * A region of its own for each queue pair, over its own slice.
 *
 * Regions here are Resource-Index restricted by default, so ibv_attach_mr()
 * binds one to exactly one queue pair and refuses the second with EEXIST.
 * That is the access class doing its job, not a limitation being worked
 * around: two queue pairs sharing a completion queue still have separate
 * memory, and it is only the completion queue that is shared.
 */
#define SLICE_LEN	(BUF_LEN / NQP)
/*
 * How many rounds of receives are kept posted ahead.
 *
 * Without this the receiver posts a round only after the previous one has
 * completed, so the sender's next message routinely arrives before there
 * is anywhere to put it. That is not a failure - the target answers
 * RC_NO_MATCH and the initiator retransmits after a back-off (SES
 * 3.4.3.6.1) - but the back-off starts at 50 ms and doubles, so paying it
 * on every one of 48 rounds turned a seconds-long test into a
 * minutes-long one that then tripped its own timeout. Real applications
 * post receives ahead for exactly this reason.
 *
 * Each round in flight needs its own buffer, since a posted receive's
 * memory must not be rewritten underneath it.
 */
#define WINDOW		8

/* where a given queue pair's round lands, within that pair's own region */
static size_t slot_off(int q, int round)
{
	return ((size_t)q * SLICE_LEN) +
	       ((size_t)(round % WINDOW) * MSG_LEN);
}

/* payload byte: depends on which queue pair, which round, and where */
static unsigned char pattern_at(int q, int round, size_t i)
{
	return (unsigned char)(((q + 1) * 97 + round * 31 + (int)i) & 0xff);
}

/*
 * Post one receive for a queue pair's round, into that round's own slot.
 * The slot is cleared first, which is safe only because nothing else has a
 * receive posted on it - that is what the window bookkeeping guarantees.
 */
static int post_one_recv(struct ibv_qp *qp, struct ibv_mr *mr, char *buf,
			 int q, int round)
{
	struct ibv_recv_wr rwr, *rbad = NULL;
	struct ibv_sge rsge;
	char *p = buf + slot_off(q, round);

	memset(p, 0, MSG_LEN);

	memset(&rsge, 0, sizeof(rsge));
	rsge.addr = (uintptr_t)p;
	rsge.length = MSG_LEN;
	rsge.lkey = mr->lkey;

	memset(&rwr, 0, sizeof(rwr));
	rwr.wr_id = ((uint64_t)(q + 1) << 32) | (uint32_t)round;
	rwr.sg_list = &rsge;
	rwr.num_sge = 1;

	return ibv_post_recv(qp, &rwr, &rbad);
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
	struct ibv_qp *qp[NQP] = { NULL, NULL };
	struct ibv_mr *mr[NQP] = { NULL, NULL };
	struct ibv_job *job = NULL;
	struct ibv_job_key *jkey = NULL;
	struct ibv_job_attr job_attr;
	struct ibv_qp_init_attr_ex attr;
	uint8_t peer[4];
	char *buf = NULL;
	bool sender;
	int num = 0, rc = 1, q, round;
	time_t deadline;
	int ri[NQP] = { RI_A, RI_B };
	int addr_idx[NQP] = { ADDR_A, ADDR_B };
	unsigned long seen[NQP];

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
	memset(buf, 0, BUF_LEN);

	for (q = 0; q < NQP; q++) {
		mr[q] = ibv_reg_mr(pd, buf + (q * SLICE_LEN), SLICE_LEN,
				   IBV_ACCESS_LOCAL_WRITE |
				   IBV_ACCESS_REMOTE_WRITE);
		if (!mr[q]) {
			fprintf(stderr, "FAIL: ibv_reg_mr[%d]: %s\n", q,
				strerror(errno));
			goto out_ctx;
		}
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

	/*
	 * The peer twice, once per Resource Index. Queue pair A talks to the
	 * far side's A and B to its B, so a completion delivered to the
	 * wrong one is a wrong payload rather than a silent success.
	 */
	for (q = 0; q < NQP; q++) {
		struct ibv_ah_attr_ex ah_attr;

		memset(&ah_attr, 0, sizeof(ah_attr));
		ah_attr.ah_attr.is_global = 1;
		ah_attr.ah_attr.port_num = 1;
		ah_attr.ah_attr.grh.sgid_index = 0;
		ah_attr.ah_attr.grh.hop_limit = 1;
		ah_attr.ah_attr.grh.flow_label = INITIATOR_ID;
		memcpy(&ah_attr.ah_attr.grh.dgid.raw[12], peer, 4);
		ah_attr.remote_qpn = (ri[q] << 12) | PID_ON_FEP;

		if (ibv_insert_addr(job, &ah_attr, addr_idx[q])) {
			fprintf(stderr, "FAIL: ibv_insert_addr[%d]: %s\n",
				q, strerror(errno));
			goto out_ctx;
		}
	}

	/* the one completion queue both queue pairs report through */
	cq = ibv_create_cq(ctx, DEPTH * NQP, NULL, NULL, 0);
	if (!cq) {
		fprintf(stderr, "FAIL: ibv_create_cq: %s\n", strerror(errno));
		goto out_ctx;
	}

	for (q = 0; q < NQP; q++) {
		memset(&attr, 0, sizeof(attr));
		attr.qp_type = IBV_QPT_RU;
		attr.send_cq = cq;
		attr.recv_cq = cq;
		attr.pd = pd;
		attr.comp_mask = IBV_QP_INIT_ATTR_PD |
				 IBV_QP_INIT_ATTR_SRC_ID |
				 IBV_QP_INIT_ATTR_SEND_OPS_FLAGS |
				 IBV_QP_INIT_ATTR_CREATE_FLAGS |
				 IBV_QP_INIT_ATTR_JKEY;
		attr.src_id = INITIATOR_ID;
		attr.job_key = jkey;
		attr.create_flags = IBV_QP_CREATE_SOURCE_QPN;
		attr.source_qpn = (ri[q] << 12) | PID_ON_FEP;
		attr.send_ops_flags = IBV_QP_EX_WITH_SEND;
		attr.cap.max_send_wr = DEPTH;
		attr.cap.max_recv_wr = DEPTH;
		attr.cap.max_send_sge = 1;
		attr.cap.max_recv_sge = 1;

		attr.comp_mask |= IBV_QP_INIT_ATTR_QP_ATTR;
		attr.qp_attr = &rts_attr;
		attr.qp_attr_mask = IBV_QP_PORT;

		qp[q] = ibv_create_qp_ex(ctx, &attr);
		if (!qp[q]) {
			fprintf(stderr, "FAIL: ibv_create_qp_ex[%d]: %s\n",
				q, strerror(errno));
			goto out_ctx;
		}

		if (ibv_attach_mr(qp[q], mr[q])) {
			fprintf(stderr, "FAIL: ibv_attach_mr[%d]: %s\n",
				q, strerror(errno));
			goto out_ctx;
		}
	}
	printf("queue pairs 0x%08x and 0x%08x share one completion queue\n",
	       qp[0]->qp_num, qp[1]->qp_num);

	seen[0] = seen[1] = 0;

	/* keep a window of receives posted ahead of the sender */
	if (!sender) {
		int r;

		for (r = 0; (r < WINDOW) && (r < ROUNDS); r++) {
			for (q = 0; q < NQP; q++) {
				if (post_one_recv(qp[q], mr[q], buf, q, r)) {
					fprintf(stderr,
						"FAIL: pre-post round %d qp "
						"%d: %s\n", r, q,
						strerror(errno));
					goto out_ctx;
				}
			}
		}
	}

	for (round = 0; round < ROUNDS; round++) {
		int got = 0, spins;

		if (sender) {
			for (q = 0; q < NQP; q++) {
				char *p = buf + slot_off(q, round);
				size_t i;

				for (i = 0; i < MSG_LEN; i++)
					p[i] = (char)pattern_at(q, round, i);
			}
		}

		for (q = 0; sender && (q < NQP); q++) {
			char *p = buf + slot_off(q, round);
			/* the queue pair is in the wr_id, so a completion
			 * delivered to the wrong one is visible even if
			 * qp_num were also wrong
			 */
			uint64_t id = ((uint64_t)(q + 1) << 32) | round;

			{
				struct ibv_qp_ex *qpx = ibv_qp_to_qp_ex(qp[q]);

				ibv_wr_start(qpx);
				qpx->wr_id = id;
				qpx->wr_flags = IBV_SEND_SIGNALED;
				ibv_wr_send(qpx);
				ibv_wr_set_sge(qpx, mr[q]->lkey, (uintptr_t)p,
					       MSG_LEN);
				ibv_wr_set_ru_addr(qpx, NULL, addr_idx[q]);
				ibv_wr_set_job_key(qpx, jkey->jkey);

				rc = ibv_wr_complete(qpx);
				if (rc) {
					fprintf(stderr,
						"FAIL: round %d qp %d "
						"ibv_wr_complete: %s\n",
						round, q, strerror(rc));
					rc = 1;
					goto out_ctx;
				}
			}
		}

		/*
		 * Both completions come off the one queue. Which order they
		 * arrive in is not promised - verbs defines no ordering
		 * between queue pairs sharing a completion queue, and this
		 * deliberately does not require one. What it does require is
		 * that both arrive, that each says which queue pair it came
		 * from, and that the two do not both claim to be the same
		 * one.
		 */
		/*
		 * Bounded by the clock, not by a spin count.
		 *
		 * A target with no receive posted answers RC_NO_MATCH, and
		 * SES 3.4.3.6.1 makes the initiator retransmit the whole
		 * message after a back-off - 50 ms here, doubling. A spin
		 * count says nothing about how long that is, and one tuned
		 * to feel generous can easily expire inside the very first
		 * back-off, which looks exactly like a message that was
		 * never delivered.
		 */
		{
			struct timespec t0;

			clock_gettime(CLOCK_MONOTONIC, &t0);
			deadline = t0.tv_sec + 30;
		}

		for (spins = 0; got < NQP; spins++) {
			struct ibv_wc wc;
			int n = ibv_poll_cq(cq, 1, &wc);
			int from;

			if (n == 0) {
				struct timespec now;

				clock_gettime(CLOCK_MONOTONIC, &now);
				if (now.tv_sec > deadline)
					break;
				continue;
			}
			if (n < 0) {
				fprintf(stderr, "FAIL: ibv_poll_cq: %s\n",
					strerror(errno));
				goto out_ctx;
			}
			if (wc.status != IBV_WC_SUCCESS) {
				fprintf(stderr,
					"FAIL: round %d: status %s (%d) "
					"wr_id 0x%llx\n", round,
					ibv_wc_status_str(wc.status),
					wc.status,
					(unsigned long long)wc.wr_id);
				goto out_ctx;
			}

			from = (int)(wc.wr_id >> 32) - 1;
			if ((from < 0) || (from >= NQP)) {
				fprintf(stderr,
					"FAIL: round %d: wr_id 0x%llx names "
					"no queue pair\n", round,
					(unsigned long long)wc.wr_id);
				goto out_ctx;
			}
			if ((uint32_t)(wc.wr_id & 0xffffffff) !=
			    (uint32_t)round) {
				fprintf(stderr,
					"FAIL: round %d: completion is for "
					"round %u\n", round,
					(uint32_t)(wc.wr_id & 0xffffffff));
				goto out_ctx;
			}
			if (wc.qp_num != qp[from]->qp_num) {
				fprintf(stderr,
					"FAIL: round %d: completion for queue "
					"pair %d says qp_num 0x%08x, expected "
					"0x%08x\n", round, from, wc.qp_num,
					qp[from]->qp_num);
				goto out_ctx;
			}

			seen[from]++;
			got++;
		}

		if (got < NQP) {
			fprintf(stderr,
				"FAIL: round %d: only %d of %d completions "
				"(seen so far: qp0 %lu, qp1 %lu)\n",
				round, got, NQP, seen[0], seen[1]);
			goto out_ctx;
		}

		/* the receiver checks it got the right bytes on each */
		if (!sender) {
			for (q = 0; q < NQP; q++) {
				char *p = buf + slot_off(q, round);
				size_t i;

				for (i = 0; i < MSG_LEN; i++) {
					if ((unsigned char)p[i] ==
					    pattern_at(q, round, i))
						continue;
					fprintf(stderr,
						"FAIL: round %d qp %d byte "
						"%zu: got 0x%02x want 0x%02x\n",
						round, q, i,
						(unsigned char)p[i],
						pattern_at(q, round, i));
					goto out_ctx;
				}
			}

			/*
			 * Top the window back up, now that this round's
			 * buffers have been checked and are free to reuse.
			 */
			if ((round + WINDOW) < ROUNDS) {
				for (q = 0; q < NQP; q++) {
					if (post_one_recv(qp[q], mr[q], buf, q,
							  round + WINDOW) == 0)
						continue;
					fprintf(stderr,
						"FAIL: re-post round %d qp "
						"%d: %s\n", round + WINDOW, q,
						strerror(errno));
					goto out_ctx;
				}
			}
		}
	}

	if ((seen[0] != ROUNDS) || (seen[1] != ROUNDS)) {
		fprintf(stderr,
			"FAIL: completions split %lu/%lu, expected %d each\n",
			seen[0], seen[1], ROUNDS);
		goto out_ctx;
	}

	printf("%d rounds, %d requests per queue pair through one completion "
	       "queue, each attributed correctly\n", ROUNDS, ROUNDS);
	printf("\nPASS: %s\n", sender ? "sent" : "received and verified");
	rc = 0;

out_ctx:
	for (q = 0; q < NQP; q++)
		if (qp[q])
			ibv_destroy_qp(qp[q]);
	if (cq)
		ibv_destroy_cq(cq);
	if (jkey)
		ibv_destroy_jkey(jkey);
	if (job)
		ibv_dealloc_job(job);
	for (q = 0; q < NQP; q++)
		if (mr[q])
			ibv_dereg_mr(mr[q]);
	free(buf);
	if (pd)
		ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
out_list:
	ibv_free_device_list(list);

	return rc;
}
