# CyberSentinel Live Monitoring

Version: 0.1.0

## Implemented

- Windows Security and Sysmon collection
- Bounded incremental collection
- Persistent event cursors
- Transactional event registration
- Event-level duplicate prevention
- Cross-batch detection windows
- Persistent findings
- Four heuristic detection rules
- Health reporting
- Regression tests

## Safety

- No automatic blocking
- No automatic account disabling
- No automatic process termination
- No external telemetry transmission
- Existing SIEM containers remain unchanged
- Full command lines are not stored in the live database

## Limitations

- Initial collection begins at the current log position.
- Possible log resets and retention gaps require review.
- Late-arriving events can affect correlation.
- Findings are heuristic and require analyst review.
- Risk scores are manually assigned.
- Long-running storage retention is not implemented.
- Alert Gateway and dashboard integration are pending.
- Continuous collection requires a supervised foreground session.
- Independent detection accuracy remains unmeasured.
