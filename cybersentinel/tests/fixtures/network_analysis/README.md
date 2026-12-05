# Synthetic network-analysis test fixture

These four invented rows and the matching expected summary are for testing CSV/JSON evidence consistency only. They are not captured traffic, actual detections, or benchmark results. The documentation-range IP addresses and standard mDNS multicast address are illustrative; no test contacts them.

The regression tests use the private local evidence pair when both files exist. With neither present (as on a clean checkout), the tests use this public fixture. A partial local pair is an error rather than silently switching sources. No private research evidence is copied or modified.
