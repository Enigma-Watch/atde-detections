// ATDE-M1-SD2 (EDR-native port) | CrowdStrike Falcon Next-Gen SIEM (CQL)
// PRODUCTION version: peer groups, host roles and the exported peer baseline are uploaded lookup files
// (atde_m1_peer_groups.csv, atde_m1_host_inventory.csv, atde_m1_wmic_peer_baseline.csv).
// LAB: use ATDE-M1-SD2.falcon.fixture.cql, which inlines the same mappings with case statements.
#event_simpleName=ProcessRollup2 event_platform=Win
| EventTime := @timestamp
| ImageFileName=/\\wmic\.exe$/i
| CommandLine=/process\s+call\s+create/i
| CommandLine=/\/node:\s*"?(?<TargetHost>[^\s"\.]+)/i
| TargetHost := upper(TargetHost)
| UserName := lower(UserName)
| match(file="atde_m1_peer_groups.csv", field=UserName, column=user, include=[peer_group], strict=false)
| match(file="atde_m1_host_inventory.csv", field=TargetHost, column=host, include=[role], strict=false)
| default(field=[peer_group, role], value="unknown")
| format("%s|%s", field=[peer_group, role], as=PeerKey)
| match(file="atde_m1_wmic_peer_baseline.csv", field=PeerKey, column=peer_key, include=[baseline_users], strict=false)
| default(field=baseline_users, value=0)
| case {
    baseline_users>0 | PeerStatus := "peer-normal" | RiskScore := 5 ;
    * | PeerStatus := "anomalous" | RiskScore := 40 ;
  }
| table([EventTime, ComputerName, UserName, peer_group, TargetHost, role, baseline_users, PeerStatus, RiskScore, CommandLine], limit=1000)
