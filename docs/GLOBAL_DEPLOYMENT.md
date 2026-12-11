# Multi-region deployment

Not shipped. Nothing in the installable package enforces data residency, replicates PostgreSQL across regions, or maps a deployment to GDPR, FedRAMP, or ISO 27001.

Sketches live under `experimental/`. The Helm chart that does ship is `deploy/helm/privatevault/`, and it does not implement the items above. Certification status is in `docs/WHAT-WE-DO-NOT-CLAIM.md`.
