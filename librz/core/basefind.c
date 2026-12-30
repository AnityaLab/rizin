// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 Oleg Bushin
// SPDX-License-Identifier: MIT

/**
 * \file
 * Calculates a list of possible base addresses candidates using the strings position
 * Original code from 2013 Michael Coppola
 * https://github.com/mncoppola/ws30/blob/master/basefind.py
 */

#include <rz_basefind.h>
#include <rz_th.h>

/**
 * Size of the blocks read from the file while collecting the pointers;
 * it is a multiple of every supported pointer size.
 */
#define BASEFIND_POINTERS_CHUNK_SIZE (0x10000)

/**
 * Interval between two calls of the user callback, in microseconds.
 */
#define BASEFIND_UI_REFRESH_US (100000)

/**
 * Sleep of the user information thread between two checks of the end of the search, in microseconds;
 * it bounds how long rz_basefind() waits for the thread after the search is over.
 */
#define BASEFIND_UI_POLL_US (1000)

/**
 * Three-way comparison of two unsigned values, without the overflows of a subtraction.
 */
#define BASEFIND_CMP_UNSIGNED(a, b) (((a) > (b)) - ((a) < (b)))

/**
 * Compares a BaseFindString key with an element of the array of strings, by residue and then by offset.
 */
#define BASEFIND_CMP_STRING(key, elem) \
	((key).residue != (elem).residue ? BASEFIND_CMP_UNSIGNED((key).residue, (elem).residue) : BASEFIND_CMP_UNSIGNED((key).offset, (elem).offset))

typedef struct basefind_string_t {
	ut64 residue; ///< String offset modulo the alignment
	ut64 offset; ///< String offset in the file
} BaseFindString;

/**
 * Unique string offsets sorted by residue and then by offset: the strings that a pointer
 * can reference from an aligned base address are a contiguous range of this array.
 */
typedef struct basefind_strings_t {
	BaseFindString *ptr;
	size_t size;
	ut64 max_offset; ///< Highest string offset
} BaseFindStrings;

/**
 * Unique pointer values read from the file, sorted in ascending order.
 */
typedef struct basefind_pointers_t {
	ut64 *ptr;
	size_t size;
} BaseFindPointers;

typedef struct basefind_thread_data_t {
	ut64 base_start; ///< First candidate base address of the thread (aligned)
	ut64 base_end; ///< End of the thread interval (exclusive)
	ut64 alignment;
	size_t pointers_begin; ///< First pointer that can reference a string from the thread interval
	size_t pointers_end; ///< End of the pointers that can reference a string from the thread interval
	size_t progress; ///< Number of pointers already checked by the thread
	ut32 score_min;
	RzThreadLock *lock;
	RzList /*<RzBaseFindScore *>*/ *scores;
	const BaseFindPointers *pointers;
	const BaseFindStrings *strings;
	RzAtomicBool *loop;
} BaseFindThreadData;

typedef struct basefind_ui_info_t {
	RzAtomicBool *loop;
	RzThreadPool *pool;
	void *user;
	RzBaseFindThreadInfoCb callback;
} BaseFindUIInfo;

static void basefind_stop_all_search_threads(RzThreadPool *pool) {
	size_t pool_size = rz_th_pool_size(pool);
	for (ut32 i = 0; i < pool_size; ++i) {
		RzThread *th = rz_th_pool_get_thread(pool, i);
		if (!th) {
			continue;
		}
		BaseFindThreadData *bftd = rz_th_get_user(th);
		rz_atomic_bool_set(bftd->loop, false);
	}
}

static RzBinFile *basefind_new_bin_file(RzCore *core) {
	// Copied from cbin.c -> rz_core_bin_whole_strings_print
	// TODO: manually creating an RzBinFile like this is a hack and abuse of RzBin API
	// If we don't want to use an RzBinFile for searching strings, the raw strings search
	// should be refactored out of bin.
	RzIODesc *desc = rz_io_desc_get(core->io, core->file->fd);
	if (!desc) {
		RZ_LOG_ERROR("basefind: cannot get RzIODesc from core.\n");
		return NULL;
	}

	RzBinFile *bf = RZ_NEW0(RzBinFile);
	if (!bf) {
		RZ_LOG_ERROR("basefind: cannot allocate RzBinFile structure.\n");
		return NULL;
	}

	bf->file = rz_str_dup(desc->name);
	bf->size = rz_io_desc_size(desc);
	if (bf->size == UT64_MAX) {
		RZ_LOG_ERROR("basefind: filesize exceeds memory size (UT64_MAX).\n");
		free(bf->file);
		free(bf);
		return NULL;
	}

	bf->buf = rz_buf_new_with_io_fd(&core->bin->iob, core->file->fd);
	bf->rbin = core->bin;
	return bf;
}

/**
 * \brief Frees the array of strings and its content.
 * \param strings The strings to free.
 */
static void basefind_strings_free(RZ_NULLABLE RZ_OWN BaseFindStrings *strings) {
	if (!strings) {
		return;
	}
	free(strings->ptr);
	free(strings);
}

/**
 * \brief Frees the array of pointers and its content.
 * \param pointers The pointers to free.
 */
static void basefind_pointers_free(RZ_NULLABLE RZ_OWN BaseFindPointers *pointers) {
	if (!pointers) {
		return;
	}
	free(pointers->ptr);
	free(pointers);
}

/**
 * \brief qsort comparator of BaseFindString: by residue and then by offset.
 */
static int basefind_string_compare(const void *a, const void *b) {
	const BaseFindString *sa = a;
	const BaseFindString *sb = b;
	return BASEFIND_CMP_STRING(*sa, *sb);
}

/**
 * \brief qsort comparator of ut64 values in ascending order.
 */
static int basefind_pointer_compare(const void *a, const void *b) {
	ut64 va = *(const ut64 *)a;
	ut64 vb = *(const ut64 *)b;
	return BASEFIND_CMP_UNSIGNED(va, vb);
}

/**
 * \brief Finds the raw strings of the file and sorts their offsets by residue modulo the alignment.
 *
 * \param core      The RzCore with the opened file.
 * \param opt       The string search options.
 * \param alignment The alignment of the candidate base addresses.
 * \return The unique string offsets, or NULL when there are no strings or on failure.
 */
static RZ_OWN BaseFindStrings *basefind_create_strings(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinStringSearchOpt *opt, ut64 alignment) {
	BaseFindStrings *strings = NULL;
	RzBinFile *alloc = NULL;
	RzBinFile *current = rz_bin_cur(core->bin);
	if (!current) {
		current = alloc = basefind_new_bin_file(core);
		if (!current) {
			return NULL;
		}
	}

	RzPVector *found = rz_bin_file_strings(current, opt);
	if (!found || rz_pvector_empty(found)) {
		RZ_LOG_ERROR("basefind: cannot find strings in binary with a minimum size of %" PFMTSZu ".\n", opt->min_length);
		goto end;
	}

	strings = RZ_NEW0(BaseFindStrings);
	if (!strings) {
		RZ_LOG_ERROR("basefind: cannot allocate BaseFindStrings.\n");
		goto end;
	}

	size_t n_found = rz_pvector_len(found);
	strings->ptr = RZ_NEWS0(BaseFindString, n_found);
	if (!strings->ptr) {
		RZ_LOG_ERROR("basefind: cannot allocate array of strings.\n");
		basefind_strings_free(strings);
		strings = NULL;
		goto end;
	}

	void **iter;
	rz_pvector_foreach (found, iter) {
		RzBinString *string = *iter;
		RZ_LOG_VERBOSE("basefind: 0x%016" PFMT64x " '%s'\n", string->paddr, string->string);
		strings->ptr[strings->size].residue = string->paddr % alignment;
		strings->ptr[strings->size].offset = string->paddr;
		strings->size++;
	}

	// the same offset can be reported more than once (i.e. with different encodings)
	// but each string must count only once in the score.
	qsort(strings->ptr, strings->size, sizeof(BaseFindString), basefind_string_compare);
	size_t n_unique = 0;
	for (size_t i = 0; i < strings->size; ++i) {
		if (n_unique > 0 && strings->ptr[n_unique - 1].offset == strings->ptr[i].offset) {
			continue;
		}
		strings->ptr[n_unique++] = strings->ptr[i];
		strings->max_offset = RZ_MAX(strings->max_offset, strings->ptr[i].offset);
	}
	strings->size = n_unique;
	RZ_LOG_INFO("basefind: located %" PFMTSZu " strings\n", strings->size);

end:
	rz_pvector_free(found);
	if (alloc) {
		rz_buf_free(alloc->buf);
		free(alloc->file);
		free(alloc);
	}
	return strings;
}

/**
 * \brief Reads every aligned word of the file as a pointer and keeps the unique values, sorted.
 *
 * The file is read in chunks of BASEFIND_POINTERS_CHUNK_SIZE bytes; a trailing part of the file
 * smaller than a pointer is ignored.
 *
 * \param core         The RzCore with the opened file (endianness via cfg.bigendian).
 * \param pointer_size The pointer size in bytes (4 or 8).
 * \return The unique pointer values, or NULL on failure.
 */
static RZ_OWN BaseFindPointers *basefind_create_pointers(RZ_NONNULL RzCore *core, size_t pointer_size) {
	rz_return_val_if_fail(pointer_size == sizeof(ut32) || pointer_size == sizeof(ut64), NULL);

	ut64 io_size = rz_io_size(core->io);
	ut64 n_words = io_size / pointer_size;
	if (n_words < 1) {
		RZ_LOG_ERROR("basefind: the file is smaller than a pointer.\n");
		return NULL;
	} else if (n_words > SIZE_MAX / sizeof(ut64)) {
		RZ_LOG_ERROR("basefind: the file is too large.\n");
		return NULL;
	}

	ut8 *chunk = NULL;
	BaseFindPointers *pointers = RZ_NEW0(BaseFindPointers);
	if (!pointers) {
		RZ_LOG_ERROR("basefind: cannot allocate BaseFindPointers.\n");
		return NULL;
	}
	pointers->ptr = RZ_NEWS(ut64, n_words);
	chunk = malloc(BASEFIND_POINTERS_CHUNK_SIZE);
	if (!pointers->ptr || !chunk) {
		RZ_LOG_ERROR("basefind: cannot allocate array of pointers.\n");
		goto fail;
	}

	bool big_endian = rz_config_get_b(core->config, "cfg.bigendian");
	ut64 words_size = n_words * pointer_size;
	for (ut64 pos = 0; pos < words_size; pos += BASEFIND_POINTERS_CHUNK_SIZE) {
		size_t size = (size_t)RZ_MIN((ut64)BASEFIND_POINTERS_CHUNK_SIZE, words_size - pos);
		if (rz_io_pread_at(core->io, pos, chunk, size) < 0) {
			RZ_LOG_ERROR("basefind: cannot read the file at 0x%" PFMT64x ".\n", pos);
			goto fail;
		}
		for (size_t off = 0; off < size; off += pointer_size) {
			pointers->ptr[pointers->size++] = pointer_size == sizeof(ut64) ? rz_read_ble64(chunk + off, big_endian) : rz_read_ble32(chunk + off, big_endian);
		}
	}
	free(chunk);
	chunk = NULL;

	qsort(pointers->ptr, pointers->size, sizeof(ut64), basefind_pointer_compare);
	size_t n_unique = 0;
	for (size_t i = 0; i < pointers->size; ++i) {
		if (n_unique > 0 && pointers->ptr[n_unique - 1] == pointers->ptr[i]) {
			continue;
		}
		pointers->ptr[n_unique++] = pointers->ptr[i];
	}
	pointers->size = n_unique;
	RZ_LOG_INFO("basefind: located %" PFMTSZu " pointers\n", pointers->size);
	return pointers;

fail:
	free(chunk);
	basefind_pointers_free(pointers);
	return NULL;
}

/**
 * \brief Returns the index of the first pointer greater or equal to \p value.
 */
static size_t basefind_pointers_lower_bound(const BaseFindPointers *pointers, ut64 value) {
	size_t idx = 0;
	rz_array_lower_bound(pointers->ptr, pointers->size, value, idx, BASEFIND_CMP_UNSIGNED);
	return idx;
}

static int basefind_score_compare(const RzBaseFindScore *a, const RzBaseFindScore *b, void *user) {
	if (b->score == a->score) {
		if (b->candidate == a->candidate) {
			return 0;
		} else if (b->candidate < a->candidate) {
			return -1;
		}
		return 1;
	} else if (b->score < a->score) {
		return -1;
	}
	return 1;
}

/**
 * \brief Adds one vote to every base address of the thread interval from which \p value points to a string.
 *
 * A base address is a candidate when it is aligned and value - base is the offset of a string; since
 * the base is a multiple of the alignment, the string offset has the same residue as \p value, and the
 * base interval [base_start, base_end) bounds the offset to (value - base_end, value - base_start].
 * Those strings are a contiguous range of the sorted array.
 *
 * \param bftd  The thread data.
 * \param votes The votes of the thread: base address -> score.
 * \param value The pointer value.
 * \return false on allocation failure, otherwise true.
 */
static bool basefind_vote(const BaseFindThreadData *bftd, HtUU *votes, ut64 value) {
	if (value < bftd->base_start) {
		return true;
	}
	const BaseFindStrings *strings = bftd->strings;
	ut64 max_offset = value - bftd->base_start;
	BaseFindString key = {
		.residue = value % bftd->alignment,
		.offset = value >= bftd->base_end ? value - bftd->base_end + 1 : 0,
	};

	size_t idx = 0;
	rz_array_lower_bound(strings->ptr, strings->size, key, idx, BASEFIND_CMP_STRING);
	for (; idx < strings->size; ++idx) {
		const BaseFindString *string = &strings->ptr[idx];
		if (string->residue != key.residue || string->offset > max_offset) {
			break;
		}
		ut64 base = value - string->offset;
		ut64 score = ht_uu_find(votes, base, NULL) + 1;
		if (!ht_uu_update(votes, base, score)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Appends a base address and its score to the shared list of scores, when the score is high enough.
 */
static bool basefind_add_score(BaseFindThreadData *bftd, const ut64 base, const ut64 score) {
	if (score < bftd->score_min) {
		// ignore any score below than score_min
		return true;
	}

	RzBaseFindScore *pair = RZ_NEW0(RzBaseFindScore);
	if (!pair) {
		RZ_LOG_ERROR("basefind: cannot allocate RzBaseFindScore.\n");
		return false;
	}
	pair->score = (ut32)RZ_MIN(score, (ut64)UT32_MAX);
	pair->candidate = base;

	rz_th_lock_enter(bftd->lock);
	if (!rz_list_append(bftd->scores, pair)) {
		rz_th_lock_leave(bftd->lock);
		free(pair);
		RZ_LOG_ERROR("basefind: cannot append new score to the scores list.\n");
		return false;
	}
	RZ_LOG_DEBUG("basefind: possible candidate at 0x%016" PFMT64x " with score of %u\n", base, pair->score);
	rz_th_lock_leave(bftd->lock);
	return true;
}

/**
 * \brief Scores the base addresses of the thread interval.
 *
 * Each pointer of the file votes for the base addresses from which it references a string;
 * the score of a base address is the number of strings referenced from it. When the search is
 * stopped, the partial scores are discarded.
 */
static void *basefind_thread_runner(BaseFindThreadData *bftd) {
	HtUU *votes = ht_uu_new();
	if (!votes) {
		RZ_LOG_ERROR("basefind: cannot allocate hashmap for the votes.\n");
		return NULL;
	}

	bool completed = true;
	for (size_t i = bftd->pointers_begin; i < bftd->pointers_end; ++i) {
		if (!rz_atomic_bool_get(bftd->loop)) {
			completed = false;
			break;
		}
		if (!basefind_vote(bftd, votes, bftd->pointers->ptr[i])) {
			RZ_LOG_ERROR("basefind: cannot store the votes.\n");
			completed = false;
			break;
		}
		bftd->progress = i + 1 - bftd->pointers_begin;
	}

	if (completed) {
		ht_uu_foreach(votes, (HtUUForeachCallback)basefind_add_score, bftd);
	}
	ht_uu_free(votes);
	return NULL;
}

/**
 * \brief Fills the user information of a thread.
 *
 * The current address is proportional to the pointers already checked by the thread,
 * since the votes do not follow the order of the base addresses.
 */
static void basefind_set_thread_info(BaseFindThreadData *bftd, RzBaseFindThreadInfo *th_info, ut32 thread_idx) {
	size_t total = bftd->pointers_end - bftd->pointers_begin;
	ut64 interval = bftd->base_end - bftd->base_start;
	ut64 offset = interval;
	ut32 percentage = 100;
	if (bftd->progress < total) {
		double done = (double)bftd->progress / (double)total;
		percentage = (ut32)(done * 100.0);
		offset = (ut64)(done * (double)interval);
		offset -= offset % bftd->alignment;
	}

	th_info->thread_idx = thread_idx;
	th_info->begin_address = bftd->base_start;
	th_info->current_address = bftd->base_start + offset;
	th_info->end_address = bftd->base_end;
	th_info->percentage = percentage;
}

/**
 * \brief Calls the user callback for every search thread every BASEFIND_UI_REFRESH_US microseconds.
 *
 * The thread checks every BASEFIND_UI_POLL_US microseconds whether the search is over, so that
 * rz_basefind() does not wait a whole refresh interval after the end of the search.
 * This thread does not care about thread-safety since it only prints data that will always
 * be available during its lifetime.
 */
static void *basefind_thread_ui(BaseFindUIInfo *ui_info) {
	RzThreadPool *pool = ui_info->pool;
	RzAtomicBool *loop = ui_info->loop;
	ut32 pool_size = rz_th_pool_size(pool);
	RzBaseFindThreadInfoCb callback = ui_info->callback;
	void *user = ui_info->user;
	RzBaseFindThreadInfo th_info;
	th_info.n_threads = pool_size;

	for (ut64 waited = BASEFIND_UI_REFRESH_US; rz_atomic_bool_get(loop); waited += BASEFIND_UI_POLL_US) {
		if (waited >= BASEFIND_UI_REFRESH_US) {
			waited = 0;
			for (ut32 i = 0; i < pool_size; ++i) {
				RzThread *th = rz_th_pool_get_thread(pool, i);
				if (!th) {
					continue;
				}
				BaseFindThreadData *bftd = rz_th_get_user(th);
				basefind_set_thread_info(bftd, &th_info, i);
				if (!callback(&th_info, user)) {
					basefind_stop_all_search_threads(pool);
					return NULL;
				}
			}
		}
		rz_sys_usleep(BASEFIND_UI_POLL_US);
	}
	return NULL;
}

static inline bool create_thread_interval(RzThreadPool *pool, BaseFindThreadData *bfd) {
	RzThread *thread = rz_th_new((RzThreadFunction)basefind_thread_runner, bfd);
	if (!thread) {
		RZ_LOG_ERROR("basefind: cannot allocate RzThread\n");
		return false;
	} else if (!rz_th_pool_add_thread(pool, thread)) {
		RZ_LOG_ERROR("basefind: cannot add thread to pool\n");
		rz_th_free(thread);
		return false;
	}
	return true;
}

/**
 * \brief Calculates a list of possible base addresses candidates using the strings position
 *
 * The code finds all the strings in memory with a minimum acceptable size (via opt.min_string_len)
 * and reads all the aligned words 32 or 64 bit large (endianness via cfg.bigendian) in the given
 * binary as pointers.
 * A base address scores one point for each string that a pointer references when the binary is
 * loaded at that base address: each pointer votes for the base addresses at the distance of a
 * string offset, thus the cost depends on the number of pointer and string pairs and not on the
 * size of the search range.
 *
 * Every candidate base address is a multiple of opt.alignment within [opt.start_address, opt.end_address),
 * thus the search begins at opt.start_address rounded up to opt.alignment. The candidates are split evenly
 * between the threads, which never exceed the number of candidates; the result does not depend on the
 * number of threads.
 *
 * The scores are added to the result list with the associated base address if their score are higher
 * than opt.min_score, otherwise they are ignored.
 *
 * It is possible via opt.callback to set a callback function that can stop the search (when returning
 * false) or display the thread statuses (the callback will be called N-times for N spawned threads.
 * A stopped thread discards its partial scores.
 *
 * \param  core     RzCore struct to use.
 * \param  options  Pointer to the RzBaseFindOpt structure.
 */
RZ_API RZ_OWN RzList /*<RzBaseFindScore *>*/ *rz_basefind(RZ_NONNULL RzCore *core, RZ_NONNULL RzBaseFindOpt *options) {
	rz_return_val_if_fail(core && options, NULL);
	RzList *scores = NULL;
	BaseFindStrings *strings = NULL;
	BaseFindPointers *pointers = NULL;
	size_t pool_size = 1;
	RzThreadPool *pool = NULL;
	RzThreadLock *lock = NULL;
	RzThread *user_thread = NULL;
	BaseFindUIInfo ui_info = { 0 };

	ut64 base_start = options->start_address;
	ut64 base_end = options->end_address;
	ut64 alignment = options->alignment;

	if (options->pointer_size != 32 && options->pointer_size != 64) {
		RZ_LOG_ERROR("basefind: supported pointer sizes are 32 and 64 bits.\n");
		return NULL;
	} else if (!core->file) {
		RZ_LOG_ERROR("basefind: the file was not opened via RzCore.\n");
		return NULL;
	} else if (base_start >= base_end) {
		RZ_LOG_ERROR("basefind: start address is greater or equal to end address.\n");
		return NULL;
	} else if (alignment < 1) {
		RZ_LOG_ERROR("basefind: the alignment is set to zero bytes.\n");
		return NULL;
	} else if (options->min_score < 1) {
		RZ_LOG_ERROR("basefind: the minimum score is set to zero.\n");
		return NULL;
	} else if (options->min_string_len < 1) {
		RZ_LOG_ERROR("basefind: the minimum string length is set to zero.\n");
		return NULL;
	}

	if (alignment < RZ_BASEFIND_BASE_ALIGNMENT) {
		RZ_LOG_WARN("basefind: the alignment is less than 0x%x bytes, "
			    "which may result in a very slow search.\n",
			RZ_BASEFIND_BASE_ALIGNMENT);
	}

	// every candidate is a multiple of the alignment, thus the first one is the start address rounded up.
	if (base_start % alignment) {
		ut64 padding = alignment - (base_start % alignment);
		if (UT64_ADD_OVFCHK(base_start, padding) || base_start + padding >= base_end) {
			RZ_LOG_ERROR("basefind: there is no address aligned to 0x%" PFMT64x " between the start and end address.\n", alignment);
			return NULL;
		}
		base_start += padding;
	}

	// number of aligned candidates in [base_start, base_end); it is always at least 1.
	ut64 n_candidates = ((base_end - base_start - 1) / alignment) + 1;
	ut64 n_threads = rz_th_max_threads(options->max_threads);
	if (n_threads > n_candidates) {
		// every thread must have at least one candidate to check.
		n_threads = n_candidates;
	}

	// Copy RzBin string search configuration.
	RzBinStringSearchOpt opt = core->bin->str_search_cfg;

	// Enforce raw binary mode, thread count & min string length.
	opt.mode = RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY;
	opt.max_threads = options->max_threads;
	opt.min_length = options->min_string_len;

	strings = basefind_create_strings(core, &opt, alignment);
	if (!strings) {
		goto rz_basefind_end;
	}

	pointers = basefind_create_pointers(core, options->pointer_size / 8);
	if (!pointers) {
		goto rz_basefind_end;
	}

	scores = rz_list_newf((RzListFree)free);
	if (!scores) {
		RZ_LOG_ERROR("basefind: cannot allocate new scores list.\n");
		goto rz_basefind_end;
	}

	pool = rz_th_pool_new((RzThreadNCores)n_threads);
	if (!pool) {
		RZ_LOG_ERROR("basefind: cannot allocate thread pool.\n");
		goto rz_basefind_end;
	}
	pool_size = rz_th_pool_size(pool);

	lock = rz_th_lock_new(false);
	if (!lock) {
		RZ_LOG_ERROR("basefind: cannot allocate thread lock.\n");
		goto rz_basefind_end;
	}

	RZ_LOG_VERBOSE("basefind: using %u threads\n", (ut32)pool_size);

	// splits the candidates evenly: the first (n_candidates % pool_size) threads check one more.
	ut64 per_thread = n_candidates / pool_size;
	ut64 remainder = n_candidates % pool_size;
	ut64 first = 0;
	for (size_t i = 0; i < pool_size; ++i) {
		BaseFindThreadData *bftd = RZ_NEW0(BaseFindThreadData);
		if (!bftd) {
			RZ_LOG_ERROR("basefind: cannot allocate BaseFindThreadData.\n");
			basefind_stop_all_search_threads(pool);
			goto rz_basefind_end;
		}
		bftd->alignment = alignment;
		bftd->base_start = base_start + (first * alignment);
		first += per_thread + (i < remainder ? 1 : 0);
		bftd->base_end = first < n_candidates ? base_start + (first * alignment) : base_end;
		// only the pointers in [base_start, base_end + max string offset) can reference a string.
		bftd->pointers_begin = basefind_pointers_lower_bound(pointers, bftd->base_start);
		bftd->pointers_end = UT64_ADD_OVFCHK(bftd->base_end, strings->max_offset)
			? pointers->size
			: basefind_pointers_lower_bound(pointers, bftd->base_end + strings->max_offset);
		bftd->score_min = options->min_score;
		bftd->lock = lock;
		bftd->scores = scores;
		bftd->pointers = pointers;
		bftd->strings = strings;
		bftd->loop = rz_atomic_bool_new(true);
		if (!create_thread_interval(pool, bftd)) {
			free(bftd);
			basefind_stop_all_search_threads(pool);
			goto rz_basefind_end;
		}
	}

	if (options->callback) {
		ui_info.pool = pool;
		ui_info.user = options->user;
		ui_info.callback = options->callback;
		ui_info.loop = rz_atomic_bool_new(true);
		user_thread = rz_th_new((RzThreadFunction)basefind_thread_ui, &ui_info);
		if (!user_thread) {
			basefind_stop_all_search_threads(pool);
			goto rz_basefind_end;
		}
	}

	// wait the pool to finish
	rz_th_pool_wait(pool);

	if (options->callback) {
		rz_atomic_bool_set(ui_info.loop, false);
		rz_th_wait(user_thread);
		rz_th_free(user_thread);
		rz_atomic_bool_free(ui_info.loop);

		RzBaseFindThreadInfo th_info;
		th_info.n_threads = pool_size;
		for (ut32 i = 0; i < pool_size; ++i) {
			RzThread *th = rz_th_pool_get_thread(pool, i);
			if (!th) {
				continue;
			}
			BaseFindThreadData *bftd = rz_th_get_user(th);
			basefind_set_thread_info(bftd, &th_info, i);
			options->callback(&th_info, options->user);
		}
	}

	rz_list_sort(scores, (RzListComparator)basefind_score_compare, NULL);

rz_basefind_end:
	if (pool) {
		for (ut32 i = 0; i < pool_size; ++i) {
			RzThread *th = rz_th_pool_get_thread(pool, i);
			if (!th) {
				continue;
			}
			BaseFindThreadData *bftd = rz_th_get_user(th);
			rz_atomic_bool_free(bftd->loop);
			free(bftd);
		}
		rz_th_pool_free(pool);
	}
	rz_th_lock_free(lock);
	basefind_strings_free(strings);
	basefind_pointers_free(pointers);
	return scores;
}
