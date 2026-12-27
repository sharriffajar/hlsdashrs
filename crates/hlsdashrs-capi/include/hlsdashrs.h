#ifndef HLSDASHRS_H
#define HLSDASHRS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HlsDashDoc HlsDashDoc;

/* Format constants */
#define HLSDASHRS_FORMAT_UNKNOWN 0
#define HLSDASHRS_FORMAT_HLS     1
#define HLSDASHRS_FORMAT_DASH    2

/* Library version string (static, do not free). */
const char *hlsdashrs_version(void);

/* Returns thread-local last error message (do not free). */
const char *hlsdashrs_last_error(void);

/* Detects manifest format: 0=unknown, 1=HLS, 2=DASH. */
int32_t hlsdashrs_detect_format(const uint8_t *data, size_t len);

/* Parses an HLS or DASH manifest. Returns NULL on error (check hlsdashrs_last_error). */
HlsDashDoc *hlsdashrs_parse(const uint8_t *data, size_t len);

/* Frees a parsed document handle. Safe on NULL. */
void hlsdashrs_doc_free(HlsDashDoc *doc);

/* Frees a heap-allocated C string returned by hlsdashrs. Safe on NULL. */
void hlsdashrs_string_free(char *ptr);

/* Document inspection accessors. */
int32_t hlsdashrs_doc_format(const HlsDashDoc *doc);
int32_t hlsdashrs_doc_is_master(const HlsDashDoc *doc);
int32_t hlsdashrs_doc_is_live(const HlsDashDoc *doc);
size_t hlsdashrs_doc_segment_count(const HlsDashDoc *doc);
size_t hlsdashrs_doc_variant_count(const HlsDashDoc *doc);
double hlsdashrs_doc_total_duration(const HlsDashDoc *doc);
double hlsdashrs_doc_target_duration(const HlsDashDoc *doc);
size_t hlsdashrs_doc_issue_count(const HlsDashDoc *doc);

/* Emits canonical M3U8 or MPD XML. Caller must free with hlsdashrs_string_free. */
char *hlsdashrs_doc_to_string(const HlsDashDoc *doc);

/* Emits compact JSON summary. Caller must free with hlsdashrs_string_free. */
char *hlsdashrs_doc_summary_json(const HlsDashDoc *doc);

/* Parses an ISO-8601 duration string into seconds. Returns 0 on success, -1 on error. */
int32_t hlsdashrs_parse_iso8601_duration(const char *input, double *out_seconds);

/* Expands a DASH segment URL template. Caller must free with hlsdashrs_string_free. */
char *hlsdashrs_expand_segment_url(
    const char *tmpl,
    const char *rep_id,
    uint64_t number,
    uint64_t time,
    uint64_t bandwidth,
    uint64_t sub_number
);

#ifdef __cplusplus
}
#endif

#endif /* HLSDASHRS_H */
