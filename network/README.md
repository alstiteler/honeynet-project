# AWS Network Setup

## Overview

This document describes the AWS network infrastructure created for the honeynet project. The network separates the honeypot systems from the private logging infrastructure using dedicated subnets and route tables.

## 1. VPC

Created the AWS VPC for the honeynet project.

- **Name:** `Honeynet-VPC`
- **VPC ID:** `vpc-078a05e5f2b9e661f`
- **CIDR:** `10.0.0.0/16`
- **Region:** `us-east-1` (N. Virginia)

## 2. Subnets

Created two subnets inside the VPC.

| Subnet | CIDR | Purpose |
|---|---|---|
| `Honeynet-DMZ-Honeypots` | `10.0.0.0/24` | Hosts the honeypot systems |
| `Honeynet-Private-Logging` | `10.0.1.0/24` | Hosts the private logging server |

Both subnets are in Availability Zone `us-east-1a`.

## 3. Internet Gateway

- **Name:** `Honeynet-IGW`
- Attached to `Honeynet-VPC`.
- Provides the internet gateway target for the DMZ route table's default route.

## 4. Route Tables

Two dedicated route tables separate the routing policies of the DMZ and private logging subnets.

### DMZ Route Table

- **Name:** `Honeynet-DMZ-RT`
- **Route table ID:** `rtb-08bb14d186af95f78`
- **Associated subnet:** `Honeynet-DMZ-Honeypots`

| Destination | Target |
|---|---|
| `10.0.0.0/16` | `local` |
| `0.0.0.0/0` | `Honeynet-IGW` |

The default route directs internet-bound traffic through the Internet Gateway.

### Private Route Table

- **Name:** `Honeynet-Private-RT`
- **Route table ID:** `rtb-04047fab5ae8ca24c`
- **Associated subnet:** `Honeynet-Private-Logging`
- **Association:** Explicitly verified in the AWS console.

| Destination | Target |
|---|---|
| `10.0.0.0/16` | `local` |

The private route table has no default internet route. Its local route allows communication with other resources inside the VPC.

## 5. Network Security Groups

Security groups control communication between the honeypot systems and the private logging infrastructure.

### Honeypot Security Group

- **Name:** `launch-wizard-3`
- **Security group ID:** `sg-0034231aac601d51c`

| Port | Protocol | Source | Purpose |
|---|---|---|---|
| 21 | TCP | Approved IP addresses | FTP |
| 22 | TCP | Approved IP addresses | Administrative SSH |
| 80 | TCP | Approved IP addresses | HTTP |
| 2222 | TCP | Approved IP addresses | Cowrie SSH honeypot |

Outbound traffic is allowed to `0.0.0.0/0`.

### Collector Security Group

- **Name:** `collector-sg`
- **Security group ID:** `sg-0116f494188467836`

| Port | Protocol | Source | Purpose |
|---|---|---|---|
| 22 | TCP | `10.0.0.0/24` | SSH access from the DMZ subnet |
| 514 | TCP | `10.0.0.0/24` | Receive forwarded rsyslog events |

Outbound traffic is allowed to `0.0.0.0/0`.

The collector has no public IP address. Its inbound rules restrict SSH and log forwarding to the internal DMZ subnet.


## 6. Network Verification

The following configurations have been verified in the AWS console:

| Component | Verification |
|---|---|
| `Honeynet-VPC` | VPC identified |
| `Honeynet-DMZ-Honeypots` | Subnet identified |
| `Honeynet-Private-Logging` | Subnet identified |
| `Honeynet-IGW` | Attached to the VPC |
| `Honeynet-DMZ-RT` | Explicit DMZ subnet association |
| `Honeynet-Private-RT` | Explicit private subnet association |
| Private route | Local route confirmed |
| DMZ internet route | `0.0.0.0/0` points to the Internet Gateway |

## 7. Network Architecture and Validation

The honeynet network uses separate DMZ and private logging subnets to isolate honeypot systems from the centralized logging infrastructure.

The DMZ subnet provides the network environment for the honeypots, while the private logging subnet hosts the collector. Dedicated route tables define the traffic paths for each subnet.

The VPC uses an Internet Gateway for DMZ internet-bound routing and an internal local route for communication between resources. The private logging subnet uses its own route table with no default internet route.

This architecture provides network separation, controlled connectivity, and a dedicated environment for collecting and monitoring honeypot activity.