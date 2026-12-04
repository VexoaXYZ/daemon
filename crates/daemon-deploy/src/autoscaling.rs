//! Local telemetry for the scaling controller. Incomplete samples are never reused.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;

async fn docker(args: &[String]) -> Option<String> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker").args(args).kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    output.status.success().then(|| String::from_utf8(output.stdout).ok()).flatten()
}

/// CPU utilization relative to each container's available CPU capacity.
pub async fn sample_cpu(containers: &[String]) -> Option<f64> {
    if containers.is_empty() || containers.len() > crate::scaling::MAX_REPLICAS as usize {
        return None;
    }
    let mut inspect = vec![
        "inspect".into(), "--format".into(),
        "{{.Name}} {{.State.Running}} {{.HostConfig.NanoCpus}} {{.HostConfig.CpuQuota}} {{.HostConfig.CpuPeriod}} {{json .HostConfig.CpusetCpus}}".into(),
    ];
    inspect.extend_from_slice(containers);
    let capacity = parse_capacity(&docker(&inspect).await?, host_cpu_capacity())?;
    let mut stats = vec!["stats".into(), "--no-stream".into(), "--format".into(), "{{json .}}".into()];
    stats.extend_from_slice(containers);
    parse_cpu(&docker(&stats).await?, containers, &capacity)
}

fn host_cpu_capacity() -> f64 {
    std::thread::available_parallelism().map(|n| n.get() as f64).unwrap_or(1.0)
}

fn parse_capacity(text: &str, host_cpus: f64) -> Option<BTreeMap<String, f64>> {
    let mut capacities = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 6 || fields[1] != "true" {
            return None;
        }
        let nano: u64 = fields[2].parse().ok()?;
        let quota: i64 = fields[3].parse().ok()?;
        let period: u64 = fields[4].parse().ok()?;
        let mut capacity = host_cpus;
        if nano > 0 {
            capacity = capacity.min(nano as f64 / 1_000_000_000.0);
        }
        if quota > 0 {
            if period == 0 { return None; }
            capacity = capacity.min(quota as f64 / period as f64);
        }
        let cpuset: String = serde_json::from_str(fields[5]).ok()?;
        if !cpuset.is_empty() {
            capacity = capacity.min(cpuset_count(&cpuset)? as f64);
        }
        if !capacity.is_finite() || capacity <= 0.0 {
            return None;
        }
        if capacities.insert(fields[0].trim_start_matches('/').to_owned(), capacity).is_some() {
            return None;
        }
    }
    Some(capacities)
}

fn cpuset_count(cpuset: &str) -> Option<u64> {
    let mut count = 0_u64;
    let mut last_end = None;
    for part in cpuset.split(',') {
        let (start, end) = match part.split_once('-') {
            Some((a,b)) => (a.parse::<u64>().ok()?, b.parse::<u64>().ok()?),
            None => { let n = part.parse::<u64>().ok()?; (n,n) },
        };
        if end < start || last_end.is_some_and(|last| start <= last) { return None; }
        count = count.checked_add(end.checked_sub(start)?.checked_add(1)?)?;
        last_end = Some(end);
    }
    Some(count)
}

fn parse_cpu(text: &str, containers: &[String], capacities: &BTreeMap<String, f64>) -> Option<f64> {
    #[derive(Deserialize)]
    struct Stat {
        #[serde(rename = "Name")]
        name: String,
        #[serde(rename = "CPUPerc")]
        cpu: String,
    }
    let mut samples = BTreeMap::new();
    for line in text.lines() {
        let stat: Stat = serde_json::from_str(line).ok()?;
        let raw: f64 = stat.cpu.strip_suffix('%')?.parse().ok()?;
        let value = raw / capacities.get(&stat.name)?;
        if !value.is_finite() || !(0.0..=101.0).contains(&value) {
            return None;
        }
        if samples.insert(stat.name, value.min(100.0)).is_some() { return None; }
    }
    if samples.len() != containers.len() || capacities.len() != containers.len() {
        return None;
    }
    let total: f64 = containers.iter().map(|name| samples.get(name).copied()).collect::<Option<Vec<_>>>()?.iter().sum();
    Some(total / containers.len() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_requires_a_valid_sample_for_every_replica() {
        let names = vec!["a".into(), "b".into()];
        let capacity = parse_capacity("/a true 500000000 0 0 \"\"\n/b true 0 100000 100000 \"\"", 4.0).unwrap();
        let stats = "{\"Name\":\"a\",\"CPUPerc\":\"40.00%\"}\n{\"Name\":\"b\",\"CPUPerc\":\"60.00%\"}";
        assert_eq!(parse_cpu(stats, &names, &capacity), Some(70.0));
        assert_eq!(parse_cpu(stats.lines().next().unwrap(), &names, &capacity), None);
        assert_eq!(parse_cpu(&format!("{stats}\n{stats}"), &names, &capacity), None);
        assert_eq!(parse_cpu(&stats.replace("40.00", "NaN"), &names, &capacity), None);
        assert_eq!(parse_cpu(&stats.replace("40.00%", "--"), &names, &capacity), None);
    }

    #[test]
    fn stopped_or_unreadable_capacity_holds() {
        assert!(parse_capacity("/a false 0 0 0 \"\"", 2.0).is_none());
        assert!(parse_capacity("/a true 0 100 0 \"\"", 2.0).is_none());
        assert_eq!(parse_capacity("/a true 0 0 0 \"0-1,4\"", 8.0).unwrap()["a"], 3.0);
        assert_eq!(cpuset_count("1-0"), None);
        assert_eq!(cpuset_count("0-2,2-4"), None);
    }
}
