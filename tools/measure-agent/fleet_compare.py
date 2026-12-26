#!/usr/bin/env python3
"""Descriptive A/B medians for comparable, explicitly same-series fleet logs."""
import argparse
import json
import math
from pathlib import Path

from fleet_summary import aggregate, SCOPE


def compare(baseline, candidate, required_runs=None):
    old=aggregate(baseline,required_runs)
    new=aggregate(candidate,required_runs)
    if any(r["diagnostic_schema"]!=2 or r["series"] is None for r in (old,new)):
        raise ValueError("comparison requires versioned logs with explicit series ID")
    if (old["series"]!=new["series"] or old["context"]!=new["context"]
            or old["seconds_per_idle_window"]!=new["seconds_per_idle_window"]
            or old["scales"].keys()!=new["scales"].keys()):
        raise ValueError("comparison requires matching series, observed context, window and scales")
    if set(old["run_ids"]).intersection(new["run_ids"]):
        raise ValueError("diagnostic run appears in both variants")
    scales={}
    for scale, prior in old["scales"].items():
        current=new["scales"][scale]
        if prior["runs"]!=current["runs"]:
            raise ValueError("comparison requires equal repetitions")
        metrics={}
        for name, before in prior["medians"].items():
            after=current["medians"][name]
            delta=after-before
            relative=None if before==0 else delta/before*100
            if relative is not None and not math.isfinite(relative):
                raise ValueError("invalid diagnostic relative difference")
            metrics[name]={"baseline_median":before,"candidate_median":after,
                           "absolute_delta":delta,"relative_percent":relative}
        scales[scale]={"runs_per_variant":prior["runs"],"metrics":metrics}
    return {"schema":1,"scope":SCOPE,"series":old["series"],"context":old["context"],
            "seconds_per_idle_window":old["seconds_per_idle_window"],
            "comparison":"descriptive medians, not paired significance or a production performance budget",
            "statistical_significance_claimed":False,
            "baseline_sha256":{"server":old["server_sha256"],"agent":old["agent_sha256"]},
            "candidate_sha256":{"server":new["server_sha256"],"agent":new["agent_sha256"]},
            "scales":scales}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline",nargs="+",type=Path,required=True)
    parser.add_argument("--candidate",nargs="+",type=Path,required=True)
    parser.add_argument("--required-runs",type=int)
    args=parser.parse_args()
    try:
        result=compare(args.baseline,args.candidate,args.required_runs)
    except (ValueError,OSError,OverflowError) as error:
        parser.exit(1,f"fleet comparison: {error}\n")
    print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False))


if __name__=="__main__":
    main()
# Selective CI benchmark: measurement-only probe.
