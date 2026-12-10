#ifndef SOLARIS_ROUTE_INTERNAL_H
#define SOLARIS_ROUTE_INTERNAL_H
#include "contracts/policy/route.h"
#include "core/domain/domain.h"
/* DOMAIN, DOMAIN-SUFFIX and DOMAIN-KEYWORD map onto the shared domain kinds. */
static inline uint32_t solaris_route_domain_kind(uint32_t route_kind)
{ return route_kind - SOLARIS_ROUTE_DOMAIN + SOLARIS_DOMAIN_EXACT; }
#endif
