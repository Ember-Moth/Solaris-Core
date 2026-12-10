#ifndef SOLARIS_TEST_OUTBOUND_VIEW_H
#define SOLARIS_TEST_OUTBOUND_VIEW_H

/* Builds the string-only view a module compile receives from the Solaris
 * Conf compiler, with synthetic positions: field i sits on line i + 2, its
 * name at column 1 and its value at column 8; the record is at 1:1. Values
 * are borrowed; numbers are formatted into the view itself, so the struct must
 * not be copied after use. */
#include "contracts/module/config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { SOLARIS_TEST_VIEW_FIELDS = 32 };
typedef struct solaris_test_view {
    solaris_config_view_t view;
    solaris_config_field_t fields[SOLARIS_TEST_VIEW_FIELDS];
    char numbers[SOLARIS_TEST_VIEW_FIELDS][24];
} solaris_test_view_t;

static inline void solaris_test_view_init(solaris_test_view_t *v)
{
    memset(v, 0, sizeof(*v));
    v->view.kind = SOLARIS_CONFIG_MAP;
    v->view.line = 1u;
    v->view.column = 1u;
    v->view.value.map.fields = v->fields;
}
static inline void solaris_test_view_text(solaris_test_view_t *v, const char *name, const char *value)
{
    size_t i = v->view.value.map.count;
    if (i == SOLARIS_TEST_VIEW_FIELDS) abort();
    v->fields[i] = (solaris_config_field_t){
        .name = name, .line = (uint32_t)i + 2u, .column = 1u,
        .value = {.kind = SOLARIS_CONFIG_STRING, .line = (uint32_t)i + 2u, .column = 8u}};
    v->fields[i].value.value.string.data = value;
    v->fields[i].value.value.string.length = strlen(value);
    v->view.value.map.count++;
}
static inline void solaris_test_view_number(solaris_test_view_t *v, const char *name, unsigned long long value)
{
    size_t i = v->view.value.map.count;
    if (i == SOLARIS_TEST_VIEW_FIELDS) abort();
    (void)snprintf(v->numbers[i], sizeof(v->numbers[i]), "%llu", value);
    solaris_test_view_text(v, name, v->numbers[i]);
}

#endif
