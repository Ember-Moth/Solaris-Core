#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include <solaris/platform.h>

#include "contracts/inbound/tun_device.h"
#include "support/runtime/event.h"
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct fixture {
    solaris_executor_t *owner;
    solaris_test_event_t done;
    int fd;
} fixture_t;

static void closed(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    /* The helper's returned fd was owned by the device, not duplicated. */
    CHECK(fcntl(f->fd, F_GETFD) < 0);
    solaris_test_event_signal(&f->done);
}

static void packet(void *context, const uint8_t *data, size_t length)
{
    (void)context;
    (void)data;
    (void)length;
}

static void native_utun(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    solaris_tun_device_options_t options = {
        .owner = f->owner, .kind = SOLARIS_TUN_DEVICE_NATIVE, .mtu = 1500,
        .queue_packet_limit = 4, .queue_byte_limit = 8192,
        .context = f, .on_packet = packet, .on_close = closed
    };
    solaris_tun_device_t *device = NULL;
    CHECK(solaris_tun_device_open(&options, &device) == SOLARIS_OK);
    solaris_utun_info_t info;
    CHECK(solaris_platform_find_utun(&info) == SOLARIS_OK);
    CHECK(strcmp(info.name, solaris_tun_device_name(device)) == 0);
    CHECK(info.interface_index != 0 && info.interface_index == if_nametoindex(info.name));
    int flags = fcntl(info.fd, F_GETFL);
    CHECK(flags >= 0 && (flags & O_NONBLOCK));
    f->fd = info.fd;
    solaris_tun_device_close(device);
}

int main(void)
{
    solaris_utun_info_t info;
    CHECK(solaris_platform_find_utun(&info) == SOLARIS_ECLOSED);
    CHECK(info.fd == -1 && !info.name[0] && !info.interface_index);
    if (geteuid() != 0) {
        puts("SKIP native utun creation: requires root on macOS");
        return 0;
    }
    fixture_t f = {0};
    solaris_runtime_services_t services;
    solaris_runtime_services_init(&services);
    solaris_budget_t *budget;
    CHECK(solaris_budget_create(1024 * 1024, &services, &budget) == SOLARIS_OK);
    solaris_executor_options_t options = {.budget = budget, .services = &services, .queue_capacity = 8,
                                          .resource_limit = 32};
    CHECK(solaris_test_event_init(&f.done, 0) == 0);
    CHECK(solaris_executor_create(&options, &f.owner) == SOLARIS_OK);
    CHECK(solaris_executor_activate(f.owner, 1) == SOLARIS_OK);
    CHECK(solaris_executor_post(f.owner, native_utun, &f) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(solaris_executor_quiesce(f.owner) == SOLARIS_OK);
    CHECK(solaris_executor_destroy(f.owner) == SOLARIS_OK);
    solaris_test_event_destroy(&f.done);
    CHECK(solaris_budget_used(budget) == 0);
    solaris_budget_release(budget);
    return 0;
}
