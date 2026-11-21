#ifndef SF_PERF_INTEL_H
#define SF_PERF_INTEL_H

typedef struct SfIntelPmu SfIntelPmu;

bool sf_host_is_intel(void);
SfIntelPmu *sf_intel_pmu_open(void);
void sf_intel_pmu_begin(SfIntelPmu *profile, bool guest);
void sf_intel_pmu_end(SfIntelPmu *profile, bool guest);
char *sf_intel_pmu_fields(const SfIntelPmu *profile);

#endif
