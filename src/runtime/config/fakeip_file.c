#include "runtime/config/fakeip.h"
#include "api/common/error.h"
#include <assert.h>
#include <string.h>

/* Built-in Fake-IP checkpoint file (solaris_engine_options_t
 * fakeip_checkpoint_path). The file holds one snapshot in the checkpoint
 * format. Reading happens on the thread pool during prepare; the pool owner
 * takes snapshots and hands them to the control owner, whose loop writes
 * them with asynchronous libuv requests: temporary file, write, fsync, close,
 * rename. Only the newest snapshot waits behind a write in flight. */

#define FILE_DEBOUNCE_MS 2000u
#define FILE_HEADER 128u
enum { WRITE_OPEN, WRITE_DATA, WRITE_SYNC, WRITE_CLOSE, WRITE_RENAME, WRITE_ABANDON_CLOSE, WRITE_ABANDON };

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8u; i++)
        v = (v << 8u) | p[i];
    return v;
}

void solaris_config_fakeip_file_log(solaris_config_manager_t *manager, solaris_status_t status, uint64_t operation_id)
{
    solaris_log_record_t record = {
        .level = status == SOLARIS_OK || status == SOLARIS_ECLOSED ? SOLARIS_LOG_INFO : SOLARIS_LOG_WARNING,
        .event = SOLARIS_LOG_FAKEIP_CHECKPOINT,
        .status = status,
        .operation_id = operation_id};
    solaris_executor_t *owner = solaris_executor_current();
    record.runtime_generation = owner ? solaris_executor_generation(owner) : manager->generation;
    memcpy(record.component, "fakeip", sizeof("fakeip"));
    solaris_log_service_emit(manager->log, &record);
}

/* ---- Reading: thread pool, synchronous requests -------------------------- */

static solaris_status_t file_read(solaris_config_manager_t *manager, solaris_buffer_t **out)
{
    /* Thread pool, synchronous requests (no callback): libuv only stores the
     * loop in the request, so none is needed (and control's is not ours). */
    uv_loop_t *loop = NULL;
    uv_fs_t request;
    int file = uv_fs_open(loop, &request, manager->fakeip_path, UV_FS_O_RDONLY, 0, NULL);
    uv_fs_req_cleanup(&request);
    if (file < 0)
        return file == UV_ENOENT ? SOLARIS_ECLOSED : SOLARIS_EIO;
    solaris_status_t rc = SOLARIS_OK;
    int result = uv_fs_fstat(loop, &request, file, NULL);
    uint64_t size = result == 0 ? request.statbuf.st_size : 0u;
    uv_fs_req_cleanup(&request);
    if (result < 0)
        rc = SOLARIS_EIO;
    else if (size > SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES)
        rc = SOLARIS_EOVERFLOW;
    else if (size < FILE_HEADER)
        rc = SOLARIS_EINVAL;
    solaris_buffer_t *buffer = NULL;
    if (rc == SOLARIS_OK)
        rc = solaris_buffer_allocate(manager->budget, (size_t)size, &buffer);
    size_t done = 0;
    while (rc == SOLARIS_OK && done < size) {
        uv_buf_t chunk = uv_buf_init((char *)solaris_buffer_mutable_data(buffer) + done, (unsigned int)(size - done));
        result = uv_fs_read(loop, &request, file, &chunk, 1, (int64_t)done, NULL);
        uv_fs_req_cleanup(&request);
        if (result <= 0)
            rc = result == 0 ? SOLARIS_EINVAL : SOLARIS_EIO; /* Shorter than its size: truncated meanwhile. */
        else
            done += (size_t)result;
    }
    (void)uv_fs_close(loop, &request, file, NULL);
    uv_fs_req_cleanup(&request);
    if (rc != SOLARIS_OK) {
        solaris_buffer_release(buffer);
        return rc;
    }
    (void)solaris_buffer_set_length(buffer, (size_t)size);
    solaris_buffer_publish(buffer);
    *out = buffer;
    return SOLARIS_OK;
}
/* Only when this prepare will create the engine's pool from the file: no
 * explicit host checkpoint, no FRESH attestation, nothing published yet. */
void solaris_config_fakeip_file_read(solaris_config_request_t *request)
{
    solaris_config_manager_t *manager = request->manager;
    const solaris_config_dns_t *dns = solaris_config_dns(request->image);
    if (!manager->fakeip_path || !dns || !dns->enabled || !dns->fakeip || request->fakeip_checkpoint ||
        (request->fakeip_flags & SOLARIS_FAKEIP_HOST_FRESH_POOL) ||
        atomic_load_explicit(&manager->fakeip_published, memory_order_acquire))
        return;
    request->fakeip_file_status = file_read(manager, &request->fakeip_file);
}
void solaris_config_fakeip_file_release(solaris_config_request_t *request)
{
    solaris_buffer_release(request->fakeip_file);
    request->fakeip_file = NULL;
}
/* The file stands in for the host's clean manifest; import checks the rest. */
solaris_status_t solaris_config_fakeip_file_manifest(const solaris_buffer_t *bytes,
                                                     solaris_fakeip_checkpoint_manifest_t *out)
{
    const uint8_t *p = solaris_buffer_data(bytes);
    if (solaris_buffer_length(bytes) < FILE_HEADER || memcmp(p, "SLRFIP01", 8u))
        return SOLARIS_EINVAL;
    uint64_t epoch = get64(p + 24), seal = get64(p + 32);
    if (!epoch || !seal)
        return SOLARIS_EINVAL;
    *out = (solaris_fakeip_checkpoint_manifest_t){.pool_epoch = epoch, .seal_id = seal, .latest_seal_id = seal,
                                                  .clean = 1};
    return SOLARIS_OK;
}

/* ---- Writing: control loop, asynchronous requests ------------------------ */

static void write_issue(solaris_config_manager_t *manager);
static void write_begin(solaris_config_manager_t *manager, solaris_buffer_t *bytes);
static void write_end(solaris_config_manager_t *manager, solaris_status_t status)
{
    solaris_fakeip_writer_t *w = &manager->fakeip_writer;
    w->writing = 0;
    solaris_buffer_release(w->current);
    w->current = NULL;
    if (status != SOLARIS_OK)
        solaris_config_fakeip_file_log(manager, status, 0);
    solaris_buffer_t *waiting = w->waiting;
    w->waiting = NULL;
    if (waiting)
        write_begin(manager, waiting);
    else
        solaris_config_manager_schedule(manager); /* Stop may be waiting for this write. */
}
static void write_advance(solaris_config_manager_t *manager, ssize_t result)
{
    solaris_fakeip_writer_t *w = &manager->fakeip_writer;
    switch (w->step) {
    case WRITE_OPEN:
        if (result < 0) {
            write_end(manager, SOLARIS_EIO);
            return;
        }
        w->file = (uv_file)result;
        w->step = WRITE_DATA;
        break;
    case WRITE_DATA:
        if (result <= 0) {
            w->failure = SOLARIS_EIO;
            w->step = WRITE_ABANDON_CLOSE;
            break;
        }
        w->offset += (size_t)result;
        if (w->offset == solaris_buffer_length(w->current))
            w->step = WRITE_SYNC;
        break;
    case WRITE_SYNC:
        w->failure = result < 0 ? SOLARIS_EIO : SOLARIS_OK;
        w->step = result < 0 ? WRITE_ABANDON_CLOSE : WRITE_CLOSE;
        break;
    case WRITE_CLOSE:
        w->file = -1;
        w->failure = result < 0 ? SOLARIS_EIO : SOLARIS_OK;
        w->step = result < 0 ? WRITE_ABANDON : WRITE_RENAME;
        break;
    case WRITE_RENAME:
        if (result >= 0) {
            write_end(manager, SOLARIS_OK);
            return;
        }
        w->failure = SOLARIS_EIO;
        w->step = WRITE_ABANDON;
        break;
    case WRITE_ABANDON_CLOSE:
        w->file = -1;
        w->step = WRITE_ABANDON;
        break;
    default: /* WRITE_ABANDON: the temporary file is removed, or never existed. */
        write_end(manager, w->failure);
        return;
    }
    write_issue(manager);
}
static void write_done(uv_fs_t *request)
{
    solaris_config_manager_t *manager = request->data;
    ssize_t result = request->result;
    uv_fs_req_cleanup(request);
    write_advance(manager, result);
}
static void write_issue(solaris_config_manager_t *manager)
{
    solaris_fakeip_writer_t *w = &manager->fakeip_writer;
    uv_loop_t *loop = solaris_runtime_control_loop(manager->engine);
    int rc;
    w->request.data = manager;
    switch (w->step) {
    case WRITE_OPEN:
        rc = uv_fs_open(loop, &w->request, w->temporary, UV_FS_O_WRONLY | UV_FS_O_CREAT | UV_FS_O_TRUNC, 0600,
                        write_done);
        break;
    case WRITE_DATA: {
        size_t length = solaris_buffer_length(w->current) - w->offset;
        uv_buf_t chunk = uv_buf_init((char *)solaris_buffer_data(w->current) + w->offset, (unsigned int)length);
        rc = uv_fs_write(loop, &w->request, w->file, &chunk, 1, (int64_t)w->offset, write_done);
        break;
    }
    case WRITE_SYNC:
        rc = uv_fs_fsync(loop, &w->request, w->file, write_done);
        break;
    case WRITE_CLOSE:
    case WRITE_ABANDON_CLOSE:
        rc = uv_fs_close(loop, &w->request, w->file, write_done);
        break;
    case WRITE_RENAME:
        rc = uv_fs_rename(loop, &w->request, w->temporary, manager->fakeip_path, write_done);
        break;
    default:
        rc = uv_fs_unlink(loop, &w->request, w->temporary, write_done);
        break;
    }
    if (rc < 0) {
        /* Never queued: no callback will run for this request. */
        uv_fs_req_cleanup(&w->request);
        write_advance(manager, rc);
    }
}
static void write_begin(solaris_config_manager_t *manager, solaris_buffer_t *bytes)
{
    solaris_fakeip_writer_t *w = &manager->fakeip_writer;
    w->writing = 1;
    w->current = bytes;
    w->offset = 0;
    w->file = -1;
    w->failure = SOLARIS_OK;
    w->step = WRITE_OPEN;
    if (!w->temporary) {
        size_t length = strlen(manager->fakeip_path);
        w->temporary = solaris_memory_allocate(manager->budget, length + sizeof(".tmp"));
        if (!w->temporary) {
            write_end(manager, SOLARIS_ENOMEM);
            return;
        }
        memcpy(w->temporary, manager->fakeip_path, length);
        memcpy(w->temporary + length, ".tmp", sizeof(".tmp"));
    }
    write_issue(manager);
}
static void write_control(void *context)
{
    solaris_config_manager_t *manager = context;
    uv_mutex_lock(&manager->mutex);
    solaris_buffer_t *bytes = manager->fakeip_next;
    manager->fakeip_next = NULL;
    manager->fakeip_file_queued = 0;
    uv_mutex_unlock(&manager->mutex);
    if (!bytes)
        return;
    solaris_fakeip_writer_t *w = &manager->fakeip_writer;
    if (w->writing) {
        solaris_buffer_release(w->waiting); /* Superseded before it was written. */
        w->waiting = bytes;
    } else
        write_begin(manager, bytes);
}
/* Pool owner: hand the newest snapshot to the control owner. */
static void file_handoff(solaris_config_manager_t *manager, solaris_buffer_t *bytes)
{
    solaris_buffer_t *superseded, *orphan = NULL;
    uv_mutex_lock(&manager->mutex);
    superseded = manager->fakeip_next;
    manager->fakeip_next = bytes;
    if (!manager->fakeip_file_queued) {
        /* Set once, before its first post; control only reads it after one. */
        if (!manager->fakeip_file_node.run)
            manager->fakeip_file_node = (solaris_control_completion_t){.run = write_control, .context = manager};
        if (manager->engine && solaris_runtime_control_post(manager->engine, &manager->fakeip_file_node) == SOLARIS_OK)
            manager->fakeip_file_queued = 1;
        else {
            orphan = manager->fakeip_next; /* No control owner left to write it. */
            manager->fakeip_next = NULL;
        }
    }
    uv_mutex_unlock(&manager->mutex);
    solaris_buffer_release(superseded);
    solaris_buffer_release(orphan);
}
/* Pool owner. */
static void file_save(solaris_config_manager_t *manager)
{
    solaris_buffer_t *bytes = NULL;
    solaris_status_t rc = solaris_fakeip_snapshot(manager->fakeip_store, &bytes, NULL);
    if (rc == SOLARIS_EACCESS)
        return; /* Never started: the file, if any, is still current. */
    if (rc != SOLARIS_OK) {
        solaris_config_fakeip_file_log(manager, rc, 0);
        return;
    }
    manager->fakeip_saved = solaris_fakeip_revision(manager->fakeip_store);
    file_handoff(manager, bytes);
}
static void file_tick(void *context, solaris_status_t status)
{
    solaris_config_manager_t *manager = context;
    manager->fakeip_timer = NULL;
    /* A stopped pool was saved by stop; a late tick must not race that. */
    if (status == SOLARIS_OK && manager->fakeip_running)
        file_save(manager);
    solaris_config_manager_release(manager);
}
void solaris_config_fakeip_file_changed(solaris_config_manager_t *manager)
{
    if (!manager->fakeip_path || manager->fakeip_timer ||
        solaris_fakeip_revision(manager->fakeip_store) == manager->fakeip_saved)
        return;
    solaris_config_manager_retain(manager);
    if (solaris_deadline_start(manager->fakeip_owner, FILE_DEBOUNCE_MS, file_tick, manager, &manager->fakeip_timer) !=
        SOLARIS_OK) {
        manager->fakeip_timer = NULL;
        solaris_config_manager_release(manager);
    }
}
void solaris_config_fakeip_file_stop(solaris_config_manager_t *manager)
{
    if (!manager->fakeip_path)
        return;
    if (manager->fakeip_timer)
        solaris_deadline_cancel(manager->fakeip_timer); /* Its callback still runs, with ECANCELLED. */
    file_save(manager);
}
/* Control owner, manager mutex held. */
int solaris_config_fakeip_file_idle(solaris_config_manager_t *manager)
{
    return !manager->fakeip_file_queued && !manager->fakeip_next && !manager->fakeip_writer.writing;
}
/* Control owner after drain. */
void solaris_config_fakeip_file_destroy(solaris_config_manager_t *manager)
{
    assert(solaris_config_fakeip_file_idle(manager));
    solaris_memory_free(manager->fakeip_writer.temporary);
    manager->fakeip_writer.temporary = NULL;
}
