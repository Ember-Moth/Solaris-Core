#include "policy/sniff/client_hello.h"

static solaris_sniff_result_t parse(const uint8_t *data, size_t length, solaris_budget_t *budget, char domain[256])
{
    (void)budget;
    return solaris_sniff_client_hello(data, length, 1, domain);
}
const solaris_sniff_module_t solaris_sniff_tls = {"sniff-tls-ports", SOLARIS_NETWORK_TCP, 443, parse};
