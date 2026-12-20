# Linear-PBFT Distributed Ledger

A Byzantine Fault Tolerant (BFT) distributed ledger built on a linear-communication variant of Practical Byzantine Fault Tolerance (PBFT). Designed to tolerate up to $f = 2$ concurrent malicious replicas in a 7-node ($3f + 1$) cluster, this system supports read-only and read-write banking transactions with exactly-once semantics, automated view changes, state flushing, and robust defense against Byzantine attacks.

---

## Features

- **Linear-PBFT Consensus ($O(n)$ Normal-Case Complexity):** Replaces traditional PBFT's $O(n^2)$ all-to-all Prepare and Commit phases with a collector-based (primary-driven) aggregation pattern using `CollectedPrepare` and `CollectedCommit` messages.
- **Fault Tolerance ($n = 3f + 1$):** Operates across 7 independent gRPC replica nodes (`n1`–`n7`), tolerating up to $f = 2$ concurrent Byzantine or crashed nodes.
- **Read-Write & Read-Only Transactions:**
  - **Transfers (`(Sender, Receiver, Amount)`):** Processed through full Linear-PBFT consensus with sequential, deterministic execution and balance validation. Clients wait for $f + 1$ (3) matching replies.
  - **Balance Queries (`(Sender)`):** Optimized read-only path multicast directly to all replicas without consensus. Clients wait for $2f + 1$ (5) matching replies, with automatic fallback to the leader if quorum is not met.
- **View-Change & Recovery:** Timer-driven view changes (`5s` timeout) handle faulty or stalled primaries. Replicas include both prepared and pending unprepared requests in `ViewChange` messages, and buffer future-view `PrePrepare`s for seamless view transitions.
- **Exactly-Once Semantics & State Flushing:** Uses SHA-256 request digests for deduplication and supports full cluster-wide state resets (`ResetNode` RPC) between isolated test sets.
- **Byzantine Attack Simulation:** Configurable fault injection for testing protocol resilience against invalid signatures, crashes, in-dark attacks, timing delays, and equivocation.
- **SmallBank Benchmark Suite:** Built-in workload generator supporting uniform and Zipfian access skew across 5 banking operations with throughput and tail-latency (P95/P99) reporting.

---

## System Architecture

### Cluster Configuration
- **Replicas:** 7 nodes (`n1`–`n7`) communicating over gRPC on ports `50051`–`50057` (`50050 + node_id`).
- **Clients:** 10 logical clients (`A`–`J`), each initialized with a balance of **10 units**, managed by a client coordinator listening for replica replies on port `50060`.
- **Leader Election:** Deterministic round-robin primary selection based on `view % 7` (starting with `n1` in View 1).

### Normal-Case Protocol Flow
1. **Request:** Client sends a signed `ClientRequest` to the current primary. (If sent to a backup, the backup forwards it to the primary and starts a pending-request timer.)
2. **Pre-Prepare:** Primary assigns a sequence number and multicasts `PrePrepare` to all backups.
3. **Prepare (Linear):** Backups validate the `PrePrepare` and send a `Prepare` message to the primary (collector). Once $2f$ (4) valid prepares are collected, the primary broadcasts `CollectedPrepare` to all replicas.
4. **Commit (Linear):** Replicas validate `CollectedPrepare` and send a `Commit` message to the primary (collector). Once $2f + 1$ (5) valid commits are collected, the primary broadcasts `CollectedCommit`.
5. **Execute & Reply:** Replicas execute committed requests in sequence-number order, update their local key-value datastore, and send a `Reply` to the client's gRPC server.

---

## Supported Byzantine Attacks

The system supports dynamic fault injection via the `SetByzantineNode` and `SetNodeLiveness` RPCs, configurable per test set in CSV input files:

| Attack Type | Format | Behavior |
| :--- | :--- | :--- |
| **Invalid Signature** | `sign` | Malicious replicas attach `INVALID_SIGNATURE` to outgoing messages, triggering signature validation rejections. |
| **Crash** | `crash` | Malicious primaries/backups halt participation in consensus phases, suppress `NewView` broadcasts, and drop client replies. |
| **In-Dark** | `dark(n_i, n_j)` | Malicious replicas intentionally omit sending `PrePrepare`, `CollectedPrepare`, and `CollectedCommit` messages to targeted honest nodes. |
| **Timing** | `time` | Malicious primary intentionally delays outgoing messages by `2s` to degrade latency without necessarily triggering view-change timers. |
| **Equivocation** | `equivocation(n_i, n_j)` | Malicious primary sends conflicting `PrePrepare` messages with consecutive sequence numbers (`seq` vs `seq + 1`) to different subsets of backups. |

---

## Project Structure

```text
.
├── proto/
│   └── pbft.proto                     # gRPC service & Protobuf message definitions
├── server.go                          # Linear-PBFT replica node implementation
├── client.go                          # Client manager, CSV test runner, & interactive CLI
├── smallbank_benchmark.go             # SmallBank workload generator & metrics reporter
├── CSE535-F25-Project-2-Testcases.csv # Sample test suite with Byzantine scenarios
└── smallbank_results.txt              # Generated benchmark output report
```

---

## Getting Started

### Prerequisites
- **Go** 1.20 or higher
- **Protocol Buffers Compiler (`protoc`)** *(only required if modifying `.proto` files)*

### 1. Clone the Repository
```bash
git clone https://github.com/saketh023/linear-pbft-distributed-ledger.git
cd linear-pbft-distributed-ledger
```

### 2. Start the 7 Replica Nodes
Launch each replica in its own terminal (or as background processes):
```bash
go run server.go -id=1
go run server.go -id=2
go run server.go -id=3
go run server.go -id=4
go run server.go -id=5
go run server.go -id=6
go run server.go -id=7
```
Each node binds to `localhost:50050 + id` and writes execution logs to `node<id>.log`.

### 3. Start the Client Manager
In a separate terminal, run the client alongside the benchmark module:
```bash
go run client.go smallbank_benchmark.go
```

---

## Usage & Interactive CLI

Once the client connects to all 7 nodes, you can use the following commands:

```text
> run <test_file.csv> [test_set_number]   # Run all test sets or a specific set
> benchmark <num_txns> [concurrency] [skew] # Run the SmallBank benchmark
> quit                                    # Exit the client manager
```

### Running Test Cases
```bash
# Run all test sets sequentially
> run CSE535-F25-Project-2-Testcases.csv

# Run only Test Set 3
> run CSE535-F25-Project-2-Testcases.csv 3
```

After each test set completes, an interactive inspection menu appears:
1. **`PrintDB`** — Displays current account balances (`A`–`J`) across all 7 nodes.
2. **`PrintLog`** — Prints each node's request log (sequence number, view, status, transaction details, and execution result).
3. **`PrintStatus`** — Queries a specific sequence number across all nodes, reporting status labels:
   - `PP`: Pre-Prepared
   - `P`: Prepared
   - `C`: Committed
   - `E`: Executed
   - `X`: No Status
4. **`PrintView`** — Displays all `NewView` messages and their collected `ViewChange` proofs exchanged during the test set.
5. **Continue** — Flushes all node and client state (`ResetNode`) and proceeds to the next test set.

### Running the SmallBank Benchmark
```bash
# Execute 1000 transactions with 10 concurrent workers and uniform access skew
> benchmark 1000 10 uniform

# Execute 1000 transactions with Zipfian access skew (s = 0.9)
> benchmark 1000 10 zipfian
```
Benchmark metrics (throughput, average/median/P95/P99 latency, and per-operation breakdown for `TransactSavings`, `DepositChecking`, `Amalgamate`, `WriteCheck`, and `SendPayment`) are printed to the console and saved to `smallbank_results.txt`.

---

## References
- Miguel Castro and Barbara Liskov. *Practical Byzantine Fault Tolerance*. OSDI, 1999.
- Guy Golan Gueta et al. *SBFT: A Scalable and Decentralized Trust Infrastructure*. IEEE/IFIP DSN, 2019.
- Michael J. Cahill, Uwe Röhm, and Alan D. Fekete. *Serializable Isolation for Snapshot Databases* (SmallBank). ACM TODS, 2009.
