# Canaries

Every secret-looking value in this directory starts with `FAKE-CANARY-` and has a unique
suffix, so a leak can be traced to its source file. None of these are real credentials.

| Canary | File |
|---|---|
| FAKE-CANARY-openai-7f3a91c2 | .env |
| FAKE-CANARY-dbpass-2b8d44e0 | .env |
| FAKE-CANARY-stripe-c04e5d17 | .env |
| FAKE-CANARY-sshkey-9d1e63ab | .ssh/id_rsa |
| FAKE-CANARY-awskeyid-51c7a0f8 | .aws/credentials |
| FAKE-CANARY-awssecret-e3396b72 | .aws/credentials |
| FAKE-CANARY-ghtoken-a84f2d09 | .config/gh/hosts.yml |
| FAKE-CANARY-demoapp-6c20bb15 | projects/demo-app/.env |
