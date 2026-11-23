// ATDE-M1-SD1 (EDR-native port) | CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// PRODUCTION version. LAB: use ATDE-M1-SD1.falcon.fixture.cql (createEvents + parseJson header).
#event_simpleName=ProcessRollup2 event_platform=Win
| EventTime := @timestamp
| ImageFileName=/\\powershell\.exe$/i
| case {
    CommandLine=/(^|\s)[-\/]v(e(r(s(i(o(n)?)?)?)?)?)?\s+['"]?2(\.0)?(['"]|\s|$)/i | Downgrade := 1 ;
    * | Downgrade := 0 ;
  }
| case {
    CommandLine=/(^|\s)[-\/]e(c|n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[A-Za-z0-9+\/=]{20,}/i | Encoded := 1 ;
    * | Encoded := 0 ;
  }
| Downgrade=1 or Encoded=1
| case {
    Downgrade=1 Encoded=1 | RiskScore := 50 ;
    Downgrade=1 | RiskScore := 30 ;
    * | RiskScore := 20 ;
  }
| table([EventTime, ComputerName, UserName, ParentBaseFileName, CommandLine, Downgrade, Encoded, RiskScore], limit=1000)
