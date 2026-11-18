# AWS Network Setup

## 1. VPC

Created the AWS VPC for the honeynet project.

- **Name:** `Honeynet-VPC`
- **CIDR:** `10.0.0.0/16`
- **Region:** `us-east-1` (N. Virginia)

## 2. Subnets

Created two separate subnets inside the VPC.

| Subnet | CIDR | Purpose |
|---|---|---|
| Honeynet-DMZ-Honeypots | `10.0.0.0/24` | Hosts Allison's honeypot machines |
| Honeynet-Private-Logging | `10.0.1.0/24` | Hosts Seth's logging server |

Both subnets are currently in Availability Zone `us-east-1a`.

## 3. Internet Gateway

- Created `Honeynet-IGW`.
- Attached the Internet Gateway to `Honeynet-VPC`.
- No internet route has been configured yet.

## 4. Route Tables

Created two separate route tables to give the DMZ and private logging subnet independent routing policies.

### DMZ Route Table

- **Name:** `Honeynet-DMZ-RT`
- **Associated subnet:** `Honeynet-DMZ-Honeypots`
- **Current route:** `10.0.0.0/16 → local`

### Private Route Table

- **Name:** `Honeynet-Private-RT`
- **Purpose:** To control traffic leaving the private logging subnet.
- **Subnet association:** Pending confirmation.
- **Planned route:** `10.0.0.0/16 → local`

## 5. Network Security Plan

- Keep the logging server private.
- Allow honeypots to forward logs to the collector through the internal VPC network.
- Use security groups to restrict communication between resources.
- Configure internet access for the honeypot subnet only after reviewing security rules.
- Avoid exposing the logging server directly to the public internet.

## 6. Next Steps

- Complete the private subnet route table association.
- Create and configure security groups.
- Configure controlled internet access for the honeypot subnet.
- Deploy honeypot and logging EC2 instances.
- Test communication and log forwarding.
