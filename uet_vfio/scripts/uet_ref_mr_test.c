// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2026 Broadcom. All rights reserved. The term Broadcom
 * refers to Broadcom Inc. and/or its subsidiaries.
 */

/*
 * Cloned memory regions, and the rule about where they may be.
 *
 * ibv_reg_mr_ex() with IBV_REG_MR_MASK_CUR_MR registers a region from
 * scratch over a range inside an existing one. The clone gets its own
 * pages, its own key and its own lifetime; the parent's only job is to say
 * where the clone is allowed to be.
 *
 * ibv_ru_rma -D exercises the case that works. What it cannot show is that
 * the rule is enforced, because it only ever asks for a range that is
 * inside. Everything below asks for one that is not, and a check that
 * quietly accepted them would look identical from there.
 *
 * This also covers registering somebody else's pages: a dma-buf made with
 * udmabuf, plainly and with a caller-chosen key. The second is the case
 * worth having - a registration that names both a dma-buf and an extended
 * attribute reaches the device by a different path than either alone, and
 * nothing else here goes down it.
 *
 *   gcc -O2 -Wall -o mrtest uet_ref_mr_test.c \
 *       -I<build>/include -L<build>/lib -libverbs
 */

/* memfd_create(), MFD_ALLOW_SEALING, F_ADD_SEALS */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/udmabuf.h>
#include <stdbool.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <infiniband/verbs.h>

#define PARENT_LEN	(64 * 1024)
#define CHILD_LEN	4096
#define DMABUF_LEN	(64 * 1024)

static int failures;

/*
 * A dma-buf over ordinary memory, so that importing one can be tested
 * without a GPU. udmabuf wants a memfd that cannot shrink underneath it.
 *
 * Returns -1 when the machine has no /dev/udmabuf, which is a skip rather
 * than a failure: the point of the test is the import path, and there is
 * nothing to import from.
 */
static int udmabuf_alloc(size_t size, int *memfd_out)
{
	struct udmabuf_create create;
	int dev, memfd, fd;

	dev = open("/dev/udmabuf", O_RDWR);
	if (dev < 0)
		return -1;

	memfd = memfd_create("uet-dmabuf", MFD_ALLOW_SEALING);
	if (memfd < 0) {
		close(dev);
		return -1;
	}

	if (ftruncate(memfd, size) ||
	    fcntl(memfd, F_ADD_SEALS, F_SEAL_SHRINK)) {
		close(memfd);
		close(dev);
		return -1;
	}

	memset(&create, 0, sizeof(create));
	create.memfd = memfd;
	create.offset = 0;
	create.size = size;

	fd = ioctl(dev, UDMABUF_CREATE, &create);
	close(dev);
	if (fd < 0) {
		close(memfd);
		return -1;
	}

	*memfd_out = memfd;

	return fd;
}

static void check(int cond, const char *what)
{
	printf("  %-52s %s\n", what, cond ? "ok" : "FAILED");
	if (!cond)
		failures++;
}

/*
 * Ask for a clone and say whether it was allowed. Every caller here knows
 * which answer it wants, so the region is closed again immediately.
 */
static bool clone_allowed(struct ibv_pd *pd, struct ibv_mr *parent,
			  void *addr, size_t length)
{
	struct ibv_mr_init_attr mra;
	struct ibv_mr *mr;

	memset(&mra, 0, sizeof(mra));
	mra.comp_mask = IBV_REG_MR_MASK_ADDR | IBV_REG_MR_MASK_CUR_MR;
	mra.addr = addr;
	mra.length = length;
	mra.access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE |
		     IBV_ACCESS_REMOTE_READ;
	mra.cur_mr = parent;

	mr = ibv_reg_mr_ex(pd, &mra);
	if (mr == NULL)
		return false;

	ibv_dereg_mr(mr);

	return true;
}

int main(void)
{
	struct ibv_device **list;
	struct ibv_context *ctx;
	struct ibv_pd *pd = NULL, *other_pd = NULL;
	struct ibv_mr *parent = NULL, *child = NULL;
	struct ibv_mr_init_attr mra;
	char *buf = NULL;
	int num = 0, rc = 1;
	int access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE |
		     IBV_ACCESS_REMOTE_READ;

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

	pd = ibv_alloc_pd(ctx);
	other_pd = ibv_alloc_pd(ctx);
	buf = aligned_alloc(4096, PARENT_LEN);
	if (!pd || !other_pd || !buf) {
		fprintf(stderr, "FAIL: pd/buffer\n");
		goto out_ctx;
	}
	memset(buf, 0x11, PARENT_LEN);

	parent = ibv_reg_mr(pd, buf, PARENT_LEN, access);
	if (!parent) {
		fprintf(stderr, "FAIL: ibv_reg_mr: %s\n", strerror(errno));
		goto out_ctx;
	}
	printf("parent [%p, +%u)\n\n", buf, PARENT_LEN);

	printf("ranges inside the parent are allowed:\n");
	check(clone_allowed(pd, parent, buf, CHILD_LEN),
	      "at the start");
	check(clone_allowed(pd, parent, buf + 8192, CHILD_LEN),
	      "in the middle");
	check(clone_allowed(pd, parent, buf + PARENT_LEN - CHILD_LEN,
			    CHILD_LEN),
	      "flush against the end");
	check(clone_allowed(pd, parent, buf, PARENT_LEN),
	      "the whole parent");

	printf("\nranges that are not are refused:\n");
	check(!clone_allowed(pd, parent, buf + PARENT_LEN - CHILD_LEN,
			     CHILD_LEN * 2),
	      "overhanging the end");
	check(!clone_allowed(pd, parent, buf - 4096, CHILD_LEN),
	      "starting before the parent");
	check(!clone_allowed(pd, parent, buf + PARENT_LEN, CHILD_LEN),
	      "starting past the end");
	check(!clone_allowed(pd, parent, buf, PARENT_LEN * 2),
	      "longer than the parent");
	check(!clone_allowed(pd, parent, buf, 0),
	      "zero length");

	printf("\nand the parent has to be one of ours:\n");
	check(!clone_allowed(other_pd, parent, buf, CHILD_LEN),
	      "parent from a different protection domain");
	check(!clone_allowed(pd, NULL, buf, CHILD_LEN),
	      "no parent at all, with the mask set");

	/*
	 * A derived region depends on the one it came from, which is what
	 * lets a device share page mappings between them: the parent cannot
	 * be deregistered while a region derived from it is still registered.
	 */
	printf("\nlifetime:\n");
	memset(&mra, 0, sizeof(mra));
	mra.comp_mask = IBV_REG_MR_MASK_ADDR | IBV_REG_MR_MASK_CUR_MR;
	mra.addr = buf + 4096;
	mra.length = CHILD_LEN;
	mra.access = access;
	mra.cur_mr = parent;

	child = ibv_reg_mr_ex(pd, &mra);
	check(child != NULL, "derived region registered");
	if (!child)
		goto out_ctx;

	check(child->lkey64 != parent->lkey64,
	      "derived region has a key of its own");

	check(ibv_dereg_mr(parent) == EBUSY,
	      "parent refuses to deregister while a derived region lives");

	check(ibv_dereg_mr(child) == 0, "derived region deregisters");
	child = NULL;

	check(ibv_dereg_mr(parent) == 0, "then the parent deregisters");
	parent = NULL;

	/*
	 * A region larger than a one-level page list can describe.
	 *
	 * The driver builds a flat array of page addresses while that array
	 * fits in a page, and a root of directories above that. The flat
	 * form needs npages * 8 bytes of *contiguous* DMA memory, which is
	 * what used to stop a region at 1 GiB - two megabytes contiguous is
	 * already a lot to ask of the allocator. Nothing below exercises the
	 * two-level path at a size where the difference matters, so this
	 * does.
	 *
	 * Skipped rather than failed when the memory is not there: the guest
	 * has a fixed amount and this asks for a good deal of it.
	 */
	printf("\nlarge regions:\n");
	{
		size_t big = (size_t)1536 * 1024 * 1024;	/* 1.5 GiB */
		void *bigbuf = mmap(NULL, big, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
				    -1, 0);

		if (bigbuf == MAP_FAILED) {
			printf("  %-52s skipped\n",
			       "1.5 GiB region (no memory)");
		} else {
			struct ibv_mr *bigmr;

			bigmr = ibv_reg_mr(pd, bigbuf, big,
					   IBV_ACCESS_LOCAL_WRITE);
			check(bigmr != NULL,
			      "1.5 GiB region registers (was capped at 1 GiB)");
			if (bigmr) {
				check(bigmr->lkey64 != 0,
				      "and has a key");
				ibv_dereg_mr(bigmr);
			}
			munmap(bigbuf, big);
		}
	}

	/*
	 * Somebody else's pages. The plain import goes to the device's
	 * dma-buf entry point; adding a caller-chosen key sends the same
	 * import through the extended one instead, which is the path that
	 * nothing else exercises.
	 */
	{
		int memfd = -1;
		int dbuf = udmabuf_alloc(DMABUF_LEN, &memfd);

		if (dbuf < 0) {
			printf("\n  %-52s %s\n",
			       "dma-buf import (no /dev/udmabuf)", "skipped");
		} else {
			struct ibv_mr *dmr;

			printf("\n");

			memset(&mra, 0, sizeof(mra));
			mra.comp_mask = IBV_REG_MR_MASK_FD |
					IBV_REG_MR_MASK_FD_OFFSET |
					IBV_REG_MR_MASK_IOVA;
			mra.fd = dbuf;
			mra.fd_offset = 0;
			mra.length = DMABUF_LEN;
			mra.access = access;

			dmr = ibv_reg_mr_ex(pd, &mra);
			if (!dmr)
				printf("    (errno %d: %s)\n", errno,
				       strerror(errno));
			check(dmr != NULL, "a dma-buf registers");
			if (dmr) {
				check(dmr->lkey64 != 0, "and has a wide key");
				ibv_dereg_mr(dmr);
			}

			/* the same import, asked for the extended way */
			memset(&mra, 0, sizeof(mra));
			mra.comp_mask = IBV_REG_MR_MASK_FD |
					IBV_REG_MR_MASK_FD_OFFSET |
					IBV_REG_MR_MASK_IOVA |
					IBV_REG_MR_MASK_RKEY;
			mra.fd = dbuf;
			mra.fd_offset = 0;
			mra.length = DMABUF_LEN;
			mra.access = access;
			/*
			 * A well-formed caller-chosen key: the vendor field
			 * (bits 48-55) must be zero and the RKey itself
			 * lives in bits 0-47, preserved verbatim.
			 */
			mra.rkey = 0x5a42ULL;

			dmr = ibv_reg_mr_ex(pd, &mra);
			if (!dmr)
				printf("    (errno %d: %s)\n", errno,
				       strerror(errno));
			check(dmr != NULL,
			      "a dma-buf with a caller-chosen key registers");
			if (dmr) {
				check((dmr->rkey64 & 0xffffffffffffULL) ==
				      0x5a42ULL,
				      "and comes back with the key asked for");
				ibv_dereg_mr(dmr);
			}

			close(dbuf);
			close(memfd);
		}
	}

	printf("\n%s: cloned regions, large regions, dma-buf\n",
	       failures ? "FAIL" : "PASS");
	rc = failures ? 1 : 0;

out_ctx:
	if (child)
		ibv_dereg_mr(child);
	if (parent)
		ibv_dereg_mr(parent);
	free(buf);
	if (other_pd)
		ibv_dealloc_pd(other_pd);
	if (pd)
		ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
out_list:
	ibv_free_device_list(list);

	return rc;
}
