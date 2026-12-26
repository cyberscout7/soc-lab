#!/bin/sh
# Convert the Sigma rules to Splunk searches with Sigma's own tool:
#   pip install sigma-cli==4.2.0 pysigma-backend-splunk==3.3.0 pysigma-pipeline-sysmon==3.1.0
cd "$(dirname "$0")" || exit 1
{
  printf '# Built from detections/sigma by build.sh. Do not edit.\n[default]\ndispatch.earliest_time = -30d\ndispatch.latest_time = now\n'
  for rule in $(ls ../sigma/*.yml | LC_ALL=C sort); do
    sigma convert -t splunk -p sysmon -p splunk_windows -f savedsearches "$rule" 2>/dev/null | sed '1,/^dispatch.latest_time/d'
  done
} > savedsearches.conf
grep -c '^search = ' savedsearches.conf
