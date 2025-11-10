// client implementation
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "pbft-module/proto"

	"google.golang.org/grpc"
)

const (
	basePort      = 50050
	numNodes      = 7
	numClients    = 10
	f             = 2
	clientTimeout = 7 * time.Second
	clientRPCPort = 50060 // client RPC server PORT
)

// ClientState represents a single client's state
type ClientState struct {
	id            string
	currentView   int32
	timer         *time.Timer
	waitingReply  bool
	replies       map[int32]*pb.Reply // replicaID -> Reply
	replyChan     chan *pb.Reply      // Channel for receiving replies
	requestDigest string              // Current request digest for matching replies
	mu            sync.Mutex
}

// ClientManager manages all 10 clients
type ClientManager struct {
	pb.UnimplementedClientServiceServer // Embed for RPC server
	clients                             map[string]*ClientState
	nodeClients                         map[int32]pb.PBFTServiceClient
	conns                               []*grpc.ClientConn
	logger                              *log.Logger
	logFile                             *os.File
	rpcServer                           *grpc.Server
	mu                                  sync.Mutex
}

// Initializing Clients
func NewClientManager() *ClientManager {
	cm := &ClientManager{
		clients:     make(map[string]*ClientState),
		nodeClients: make(map[int32]pb.PBFTServiceClient),
		conns:       make([]*grpc.ClientConn, 0),
	}

	for i := 0; i < numClients; i++ {
		clientID := string(rune('A' + i))
		cm.clients[clientID] = &ClientState{
			id:            clientID,
			currentView:   1,
			waitingReply:  false,
			replies:       make(map[int32]*pb.Reply),
			replyChan:     make(chan *pb.Reply, numNodes), // Buffered channel
			requestDigest: "",
		}
	}

	return cm
}

// initializing client log file
func (cm *ClientManager) setupLogger() {
	logFileName := "client.log"
	os.Remove(logFileName)

	var err error
	cm.logFile, err = os.OpenFile(logFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		panic(fmt.Sprintf("Failed to open client log file: %v", err))
	}

	cm.logger = log.New(cm.logFile, "[Client] ", log.LstdFlags)
	cm.logger.Printf("Client Manager initialized")
}

// establish gRPC connections to all nodes
func (cm *ClientManager) connectToNodes() {
	cm.logger.Printf("Connecting to all %d nodes...", numNodes)

	for i := int32(1); i <= numNodes; i++ {
		addr := fmt.Sprintf("localhost:%d", basePort+i)
		conn, err := grpc.Dial(addr, grpc.WithInsecure(), grpc.WithBlock(), grpc.WithTimeout(5*time.Second))
		if err != nil {
			cm.logger.Printf("Warning: Failed to connect to node %d: %v", i, err)
			continue
		}

		cm.conns = append(cm.conns, conn)
		cm.nodeClients[i] = pb.NewPBFTServiceClient(conn)
		cm.logger.Printf("Connected to node %d", i)
	}
}

// closes all gRPC connections
func (cm *ClientManager) closeConnections() {
	for _, conn := range cm.conns {
		conn.Close()
	}
	if cm.rpcServer != nil {
		cm.rpcServer.Stop()
	}
}

// starts client RPC server to receive replies from replicas
func (cm *ClientManager) startRPCServer() {
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", clientRPCPort))
	if err != nil {
		panic(fmt.Sprintf("Failed to listen on port %d: %v", clientRPCPort, err))
	}

	cm.rpcServer = grpc.NewServer()
	pb.RegisterClientServiceServer(cm.rpcServer, cm)

	cm.logger.Printf("Client RPC server started on port %d", clientRPCPort)

	go func() {
		if err := cm.rpcServer.Serve(lis); err != nil {
			cm.logger.Printf("Client RPC server failed: %v", err)
		}
	}()
}

// handle incoming reply messages from replicas
func (cm *ClientManager) SendReply(ctx context.Context, reply *pb.Reply) (*pb.Empty, error) {
	clientID := reply.ClientId

	client, exists := cm.clients[clientID]
	if !exists {
		cm.logger.Printf("Received reply for unknown client %s", clientID)
		return &pb.Empty{}, nil
	}

	cm.logger.Printf("Client %s received reply from replica %d: success=%v, message=%s",
		clientID, reply.ReplicaId, reply.Success, reply.Message)

	// Send to client's reply channel
	select {
	case client.replyChan <- reply:
		// Reply queued successfully
	default:
		// Channel full, log warning
		cm.logger.Printf("Warning: Reply channel full for client %s", clientID)
	}

	return &pb.Empty{}, nil
}

// to send a client request to the current leader
func (cm *ClientManager) sendRequest(clientID string, req *pb.ClientRequest) (*pb.Reply, error) {
	client := cm.clients[clientID]
	client.mu.Lock()
	leaderID := client.currentView % numNodes
	if leaderID == 0 {
		leaderID = numNodes
	}
	client.mu.Unlock()

	cm.logger.Printf("Client %s sending request to node %d (leader of view %d): type=%v",
		clientID, leaderID, client.currentView, req.RequestType)

	// Try sending to the leader
	if nodeClient, ok := cm.nodeClients[leaderID]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), clientTimeout)
		defer cancel()

		reply, err := nodeClient.SendClientRequest(ctx, req)
		if err != nil {
			cm.logger.Printf("Client %s: Failed to send to node %d: %v", clientID, leaderID, err)
			return nil, err
		}

		cm.logger.Printf("Client %s received reply from node %d: success=%v, balance=%d",
			clientID, reply.ReplicaId, reply.Success, reply.Balance)

		// Update view if needed
		client.mu.Lock()
		if reply.View > client.currentView {
			client.currentView = reply.View
			cm.logger.Printf("Client %s updated to view %d", clientID, reply.View)
		}
		client.mu.Unlock()

		return reply, nil
	}

	return nil, fmt.Errorf("node %d not available", leaderID)
}

// to send a request to all nodes
func (cm *ClientManager) multicastRequest(clientID string, req *pb.ClientRequest) {
	cm.logger.Printf("Client %s multicasting request to all nodes after timeout", clientID)

	for nodeID, nodeClient := range cm.nodeClients {
		go func(nid int32, nc pb.PBFTServiceClient) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			_, err := nc.SendClientRequest(ctx, req)
			if err != nil {
				cm.logger.Printf("Client %s: Failed to multicast to node %d: %v", clientID, nid, err)
			}
		}(nodeID, nodeClient)
	}
}

// send a read-only request to all nodes
func (cm *ClientManager) sendReadOnlyRequest(clientID string, req *pb.ClientRequest) (int32, error) {
	cm.logger.Printf("Client %s sending read-only request to all nodes", clientID)

	client := cm.clients[clientID]
	client.mu.Lock()
	client.replies = make(map[int32]*pb.Reply)
	client.mu.Unlock()

	var wg sync.WaitGroup

	for nodeID, nodeClient := range cm.nodeClients {
		wg.Add(1)
		go func(nid int32, nc pb.PBFTServiceClient) {
			defer wg.Done()

			ctx, cancel := context.WithTimeout(context.Background(), clientTimeout)
			defer cancel()

			reply, err := nc.SendClientRequest(ctx, req)
			if err != nil {
				cm.logger.Printf("Client %s: No reply from node %d: %v", clientID, nid, err)
				return
			}

			if reply.Success {
				client.mu.Lock()
				client.replies[nid] = reply
				client.mu.Unlock()

				cm.logger.Printf("Client %s: Received read-only reply from node %d: balance=%d",
					clientID, nid, reply.Balance)
			}
		}(nodeID, nodeClient)
	}

	wg.Wait()

	// Check if we have 2f+1 matching replies
	client.mu.Lock()
	defer client.mu.Unlock()

	balanceCounts := make(map[int32]int)
	for _, reply := range client.replies {
		balanceCounts[reply.Balance]++
	}

	for balance, count := range balanceCounts {
		if count >= 2*f+1 {
			cm.logger.Printf("Client %s: Read-only request successful with %d matching replies, balance=%d",
				clientID, count, balance)
			return balance, nil
		}
	}

	cm.logger.Printf("Client %s: Read-only request failed, not enough matching replies (got %d replies)",
		clientID, len(client.replies))
	return 0, fmt.Errorf("insufficient matching replies")
}

// executeTransaction executes a single transaction with detailed logging
func (cm *ClientManager) executeTransaction(tx Transaction, txNum int, totalTx int) error {
	clientID := tx.ClientID
	client := cm.clients[clientID]

	if tx.IsBalance {
		// Balance query - read-only request
		fmt.Printf("Transaction %d/%d: (%s)\n", txNum, totalTx, clientID)
		fmt.Printf("[Client %s] Querying balance (read-only)\n", clientID)

		req := &pb.ClientRequest{
			ClientId:    clientID,
			Sender:      clientID,
			Receiver:    "",
			Amount:      0,
			RequestType: pb.RequestType_BALANCE,
			Timestamp:   time.Now().UnixNano(),
			Signature:   cm.sign(clientID, "balance"),
		}

		// Try read only req first
		fmt.Printf("[Client %s] Sending read-only request to all nodes\n", clientID)
		balance, err := cm.sendReadOnlyRequest(clientID, req)
		if err != nil {
			// Retry as read-write req
			fmt.Printf("[Client %s] Read-only failed, retrying as read-write request\n", clientID)
			cm.logger.Printf("Client %s: Retrying balance as read-write request", clientID)
			req.RequestType = pb.RequestType_BALANCE // Keep as balance but send to leader

			client.mu.Lock()
			leaderID := client.currentView % numNodes
			if leaderID == 0 {
				leaderID = numNodes
			}
			client.mu.Unlock()

			fmt.Printf("[Client %s] Connecting to node %d at localhost:%d\n", clientID, leaderID, basePort+leaderID)
			_, err = cm.sendRequest(clientID, req)
			if err != nil {
				fmt.Printf("[Client %s] FAILED: %v\n", clientID, err)
				return err
			}
			fmt.Printf("[Client %s] SUCCESS: Balance query completed\n", clientID)
		} else {
			fmt.Printf("[Client %s] SUCCESS: Balance = %d\n", clientID, balance)
		}
	} else {
		// Transfer transaction - requires consensus
		fmt.Printf("Transaction %d/%d: (%s->%s,%d)\n", txNum, totalTx, tx.Sender, tx.Receiver, tx.Amount)

		client.mu.Lock()
		leaderID := client.currentView % numNodes
		if leaderID == 0 {
			leaderID = numNodes
		}
		// Clear previous replies
		client.replies = make(map[int32]*pb.Reply)
		// Drain reply channel
		for len(client.replyChan) > 0 {
			<-client.replyChan
		}
		client.mu.Unlock()

		fmt.Printf("[Client %s] Connecting to node %d at localhost:%d\n", clientID, leaderID, basePort+leaderID)
		fmt.Printf("[Client %s] Connected to node %d\n", clientID, leaderID)
		fmt.Printf("[Client %s] Sending transaction: %s -> %s, amount: %d\n", clientID, tx.Sender, tx.Receiver, tx.Amount)
		fmt.Printf("[Client %s] Sending to leader %d (timeout: 5s)\n", clientID, leaderID)

		req := &pb.ClientRequest{
			ClientId:    clientID,
			Sender:      tx.Sender,
			Receiver:    tx.Receiver,
			Amount:      tx.Amount,
			RequestType: pb.RequestType_TRANSFER,
			Timestamp:   time.Now().UnixNano(),
			Signature:   cm.sign(clientID, fmt.Sprintf("transfer_%s_%s_%d", tx.Sender, tx.Receiver, tx.Amount)),
		}

		// Send to the leader
		_, err := cm.sendRequest(clientID, req)
		if err != nil {
			fmt.Printf("[Client %s] FAILED to send request: %v\n", clientID, err)
			cm.logger.Printf("Client %s: Transfer failed to send: %v", clientID, err)
			return err
		}

		// Wait for f+1 matching replies from different replicas
		cm.logger.Printf("Client %s: Waiting for %d matching replies...", clientID, f+1)
		fmt.Printf("[Client %s] Waiting for %d replies from replicas...\n", clientID, f+1)

		timeout := time.NewTimer(clientTimeout)
		defer timeout.Stop()

		matchingReplies := make(map[string]int)    // result message -> count
		replicaResults := make(map[string][]int32) // result message -> replica IDs
		retryCount := 0
		maxRetries := 2 // Allow 2 retries (initial + 2 retries = 3 total attempts)

		for {
			select {
			case reply := <-client.replyChan:
				client.mu.Lock()

				// Check if already received a reply from this replica
				if _, exists := client.replies[reply.ReplicaId]; exists {
					cm.logger.Printf("Client %s: Ignoring duplicate reply from replica %d", clientID, reply.ReplicaId)
					client.mu.Unlock()
					continue
				}

				// Store reply (first time from this replica)
				client.replies[reply.ReplicaId] = reply

				// Count matching replies by result message
				resultKey := fmt.Sprintf("%v:%s", reply.Success, reply.Message)
				matchingReplies[resultKey]++
				replicaResults[resultKey] = append(replicaResults[resultKey], reply.ReplicaId)

				cm.logger.Printf("Client %s: Received reply %d/%d from replica %d: %s",
					clientID, len(client.replies), f+1, reply.ReplicaId, resultKey)

				// Check if we have f+1 matching replies
				if matchingReplies[resultKey] >= f+1 {
					cm.logger.Printf("Client %s: Got %d matching replies: %s from replicas %v",
						clientID, matchingReplies[resultKey], resultKey, replicaResults[resultKey])

					if reply.Success {
						fmt.Printf("[Client %s] SUCCESS Transaction completed with %d matching replies from replicas %v\n",
							clientID, matchingReplies[resultKey], replicaResults[resultKey])
					} else {
						fmt.Printf("[Client %s] FAILED Transaction: %s (%d matching replies from replicas %v)\n",
							clientID, reply.Message, matchingReplies[resultKey], replicaResults[resultKey])
					}
					client.mu.Unlock()
					return nil
				}
				client.mu.Unlock()

			case <-timeout.C:
				client.mu.Lock()
				numReplies := len(client.replies)
				client.mu.Unlock()

				cm.logger.Printf("Client %s: Timeout waiting for replies, got %d replies (retry %d/%d)",
					clientID, numReplies, retryCount, maxRetries)

				if retryCount >= maxRetries {
					fmt.Printf("[Client %s] TIMEOUT: Only received %d replies after %d retries, need %d\n",
						clientID, numReplies, maxRetries, f+1)
					cm.logger.Printf("Client %s: Transaction failed after %d retries", clientID, maxRetries)
					return fmt.Errorf("timeout waiting for f+1 replies after %d retries", maxRetries)
				}

				fmt.Printf("[Client %s] TIMEOUT: Only received %d replies, need %d (retry %d/%d)\n",
					clientID, numReplies, f+1, retryCount+1, maxRetries)

				// Multicast request to all nodes and wait again
				cm.logger.Printf("Client %s: Retrying by multicasting to all nodes (attempt %d)", clientID, retryCount+1)
				fmt.Printf("[Client %s] Retrying by multicasting to all nodes (attempt %d/%d)...\n", clientID, retryCount+1, maxRetries)
				cm.multicastRequest(clientID, req)

				retryCount++
				// Reset timeout for retry
				timeout.Reset(clientTimeout)
			}
		}
	}

	return nil
}

// sign creates a simple signature
func (cm *ClientManager) sign(clientID string, data string) string {
	return fmt.Sprintf("SIG_%s_%s", clientID, data[:min(8, len(data))])
}

// displayPrintDB displays the datastore of all nodes
func (cm *ClientManager) displayPrintDB() {
	fmt.Println("\n========================================")
	fmt.Println("DATABASE STATE (All Nodes)")
	fmt.Println("========================================")

	// Sort node IDs
	nodeIDs := make([]int32, 0, len(cm.nodeClients))
	for nodeID := range cm.nodeClients {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool {
		return nodeIDs[i] < nodeIDs[j]
	})

	// Display in sorted order
	for _, nodeID := range nodeIDs {
		client := cm.nodeClients[nodeID]
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		resp, err := client.PrintDB(ctx, &pb.NodeRequest{NodeId: nodeID})
		if err != nil {
			fmt.Printf("\nNode %d: [ERROR - %v]\n", nodeID, err)
			continue
		}

		fmt.Printf("\n=== Node %d Datastore ===\n", resp.NodeId)
		for _, entry := range resp.Entries {
			fmt.Printf("Client %s: %d\n", entry.ClientId, entry.Balance)
		}
	}
	fmt.Println("\n========================================\n")
}

// displayPrintLog displays the request log of all nodes
func (cm *ClientManager) displayPrintLog() {
	fmt.Println("\n========================================")
	fmt.Println("REQUEST LOGS (All Nodes)")
	fmt.Println("========================================")

	// Sort node IDs
	nodeIDs := make([]int32, 0, len(cm.nodeClients))
	for nodeID := range cm.nodeClients {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool {
		return nodeIDs[i] < nodeIDs[j]
	})

	// Display in sorted order
	for _, nodeID := range nodeIDs {
		client := cm.nodeClients[nodeID]
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		resp, err := client.PrintLog(ctx, &pb.NodeRequest{NodeId: nodeID})
		if err != nil {
			fmt.Printf("\nNode %d: [ERROR - %v]\n", nodeID, err)
			continue
		}

		fmt.Printf("\n=== Node %d Request Log ===\n", resp.NodeId)
		if len(resp.Entries) == 0 {
			fmt.Println("No requests logged")
		} else {
			for _, entry := range resp.Entries {
				resultStr := ""
				if entry.ExecutionResult != "" {
					resultStr = fmt.Sprintf(", Result=%s", entry.ExecutionResult)
				}
				fmt.Printf("Seq=%d, View=%d, Status=%s, Type=%s, %s->%s, Amount=%d%s\n",
					entry.SeqNum, entry.View, entry.Status, entry.RequestType,
					entry.Sender, entry.Receiver, entry.Amount, resultStr)
			}
		}
	}
	fmt.Println("\n========================================\n")
}

// displayPrintStatus displays the status of a specific sequence number across all nodes
func (cm *ClientManager) displayPrintStatus(seqNum int32) {
	fmt.Printf("\n========================================\n")
	fmt.Printf("STATUS for Sequence Number %d\n", seqNum)
	fmt.Println("========================================")

	// Sort node IDs
	nodeIDs := make([]int32, 0, len(cm.nodeClients))
	for nodeID := range cm.nodeClients {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool {
		return nodeIDs[i] < nodeIDs[j]
	})

	// Display in sorted order
	for _, nodeID := range nodeIDs {
		client := cm.nodeClients[nodeID]
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		resp, err := client.PrintStatus(ctx, &pb.StatusRequest{NodeId: nodeID, SeqNum: seqNum})
		if err != nil {
			fmt.Printf("Node %d: [ERROR - %v]\n", nodeID, err)
			continue
		}

		if len(resp.NodeStatuses) > 0 {
			fmt.Printf("Node %d: Seq=%d, Status=%s\n", resp.NodeStatuses[0].NodeId, resp.SeqNum, resp.NodeStatuses[0].Status)
		}
	}
	fmt.Println("========================================\n")
}

// displayPrintView displays all new-view messages from all nodes
func (cm *ClientManager) displayPrintView() {
	fmt.Println("\n========================================")
	fmt.Println("VIEW CHANGE MESSAGES (All Nodes)")
	fmt.Println("========================================")

	// Sort node IDs
	nodeIDs := make([]int32, 0, len(cm.nodeClients))
	for nodeID := range cm.nodeClients {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool {
		return nodeIDs[i] < nodeIDs[j]
	})

	// Display in sorted order
	for _, nodeID := range nodeIDs {
		client := cm.nodeClients[nodeID]
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		resp, err := client.PrintView(ctx, &pb.NodeRequest{NodeId: nodeID})
		if err != nil {
			fmt.Printf("\nNode %d: [ERROR - %v]\n", nodeID, err)
			continue
		}

		fmt.Printf("\n=== Node %d New-View Messages ===\n", resp.NodeId)
		if len(resp.NewViews) == 0 {
			fmt.Println("No view changes occurred")
		} else {
			for idx, nv := range resp.NewViews {
				fmt.Printf("New-View #%d: View=%d, ViewChanges=%d, PrePrepares=%d\n",
					idx+1, nv.NewView, len(nv.ViewChanges), len(nv.PrePrepares))

				for vcIdx, vc := range nv.ViewChanges {
					fmt.Printf("  VC #%d from Replica %d: Prepared=%d\n",
						vcIdx+1, vc.ReplicaId, len(vc.Prepared))
				}
			}
		}
	}
	fmt.Println("\n========================================\n")
}

// resetAllNodes resets the state of all nodes
func (cm *ClientManager) resetAllNodes() {
	cm.logger.Printf("Resetting all nodes for next test set")

	for nodeID, client := range cm.nodeClients {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		_, err := client.ResetNode(ctx, &pb.NodeRequest{NodeId: nodeID})
		if err != nil {
			cm.logger.Printf("Warning: Failed to reset node %d: %v", nodeID, err)
		}
	}

	cm.logger.Printf("All nodes reset complete")
}

// configureByzantineNodes configures Byzantine behavior on specified nodes
func (cm *ClientManager) configureByzantineNodes(testSet TestSet) {
	if len(testSet.Byzantine) == 0 {
		return
	}

	cm.logger.Printf("Configuring Byzantine nodes: %v with attacks: %v", testSet.Byzantine, testSet.Attacks)

	for _, byzNodeID := range testSet.Byzantine {
		if client, ok := cm.nodeClients[byzNodeID]; ok {
			attackStr := testSet.Attacks[byzNodeID]

			// Parse attack string to extract attack type and targets
			darkTargets := make([]int32, 0)
			equivocTargets := make([]int32, 0)
			mainAttackType := ""

			// Split by semicolon to handle multiple attacks
			attackParts := strings.Split(attackStr, ";")
			for _, part := range attackParts {
				part = strings.TrimSpace(part)

				if part == "crash" {
					mainAttackType = "crash"
				} else if part == "sign" {
					mainAttackType = "sign"
				} else if part == "time" {
					mainAttackType = "time"
				} else if strings.HasPrefix(part, "dark(") {
					targetStr := strings.TrimPrefix(part, "dark(")
					targetStr = strings.TrimSuffix(targetStr, ")")
					targets := strings.Split(targetStr, ",")
					for _, t := range targets {
						t = strings.TrimSpace(t)
						if strings.HasPrefix(t, "n") {
							nodeNum, _ := strconv.Atoi(t[1:])
							darkTargets = append(darkTargets, int32(nodeNum))
						}
					}
				} else if strings.HasPrefix(part, "equivocation(") {
					mainAttackType = "equivocation"
					targetStr := strings.TrimPrefix(part, "equivocation(")
					targetStr = strings.TrimSuffix(targetStr, ")")
					targets := strings.Split(targetStr, ",")
					for _, t := range targets {
						t = strings.TrimSpace(t)
						if strings.HasPrefix(t, "n") {
							nodeNum, _ := strconv.Atoi(t[1:])
							equivocTargets = append(equivocTargets, int32(nodeNum))
						}
					}
				}
			}

			// If no main attack type found, default to the first part
			if mainAttackType == "" && len(attackParts) > 0 {
				mainAttackType = strings.TrimSpace(attackParts[0])
			}

			config := &pb.ByzantineConfig{
				NodeId:         byzNodeID,
				AttackType:     mainAttackType,
				DarkTargets:    darkTargets,
				EquivocTargets: equivocTargets,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			_, err := client.SetByzantineNode(ctx, config)
			if err != nil {
				cm.logger.Printf("Warning: Failed to configure Byzantine node %d: %v", byzNodeID, err)
			} else {
				cm.logger.Printf("Byzantine node %d configured with attack: %s, dark targets: %v, equivoc targets: %v",
					byzNodeID, mainAttackType, darkTargets, equivocTargets)
			}
		}
	}
}

// configure which nodes are live/active for this test set
func (cm *ClientManager) configureLiveNodes(testSet TestSet) {
	cm.logger.Printf("Configuring LiveNodes: %v", testSet.LiveNodes)

	liveNodeSet := make(map[int32]bool)
	for _, nodeID := range testSet.LiveNodes {
		liveNodeSet[nodeID] = true
	}

	for nodeID := int32(1); nodeID <= 7; nodeID++ {
		if client, ok := cm.nodeClients[nodeID]; ok {
			isLive := liveNodeSet[nodeID]

			config := &pb.LivenessConfig{
				NodeId: nodeID,
				IsLive: isLive,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			_, err := client.SetNodeLiveness(ctx, config)
			if err != nil {
				cm.logger.Printf("Warning: Failed to configure liveness for node %d: %v", nodeID, err)
			} else {
				cm.logger.Printf("Node %d liveness set to: %v", nodeID, isLive)
			}
		}
	}
}

// Transaction represents a client transaction
type Transaction struct {
	ClientID  string
	Sender    string
	Receiver  string
	Amount    int32
	IsBalance bool
	TxNum     int
	TotalTx   int
}

// TestSet represents a complete test set
type TestSet struct {
	SetNumber    int
	Transactions []Transaction
	LiveNodes    []int32
	Byzantine    []int32
	Attacks      map[int32]string
}

// to parse the test cases file
func (cm *ClientManager) parseTestCases(filename string) ([]TestSet, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}

	testSets := make([]TestSet, 0)
	var currentSet *TestSet

	for i, record := range records {
		if i == 0 {
			continue
		}

		// Check if this is a new set
		if record[0] != "" {
			if currentSet != nil {
				testSets = append(testSets, *currentSet)
			}

			setNum, _ := strconv.Atoi(record[0])
			currentSet = &TestSet{
				SetNumber:    setNum,
				Transactions: make([]Transaction, 0),
				LiveNodes:    make([]int32, 0),
				Byzantine:    make([]int32, 0),
				Attacks:      make(map[int32]string),
			}

			liveStr := strings.Trim(record[2], "[] ")
			if liveStr != "" {
				liveParts := strings.Split(liveStr, ",")
				for _, part := range liveParts {
					part = strings.TrimSpace(part)
					if strings.HasPrefix(part, "n") {
						nodeNum, _ := strconv.Atoi(part[1:])
						currentSet.LiveNodes = append(currentSet.LiveNodes, int32(nodeNum))
					}
				}
			}

			byzStr := strings.Trim(record[3], "[] ")
			if byzStr != "" {
				byzParts := strings.Split(byzStr, ",")
				for _, part := range byzParts {
					part = strings.TrimSpace(part)
					if strings.HasPrefix(part, "n") {
						nodeNum, _ := strconv.Atoi(part[1:])
						currentSet.Byzantine = append(currentSet.Byzantine, int32(nodeNum))
					}
				}
			}

			// Parse attacks
			attackStr := strings.Trim(record[4], "[] ")
			if attackStr != "" && len(currentSet.Byzantine) > 0 {
				for _, byzNode := range currentSet.Byzantine {
					currentSet.Attacks[byzNode] = attackStr
				}
			}
		}

		// Parse transaction
		txStr := strings.Trim(record[1], " ")
		if txStr != "" && currentSet != nil {
			tx := cm.parseTransaction(txStr)
			if tx != nil {
				currentSet.Transactions = append(currentSet.Transactions, *tx)
			}
		}
	}

	// Add last set
	if currentSet != nil {
		testSets = append(testSets, *currentSet)
	}

	return testSets, nil
}

// to parse a transaction string
func (cm *ClientManager) parseTransaction(txStr string) *Transaction {
	txStr = strings.Trim(txStr, "() ")
	parts := strings.Split(txStr, ",")

	if len(parts) == 1 {
		clientID := strings.TrimSpace(parts[0])
		return &Transaction{
			ClientID:  clientID,
			Sender:    clientID,
			IsBalance: true,
		}
	} else if len(parts) == 3 {
		sender := strings.TrimSpace(parts[0])
		receiver := strings.TrimSpace(parts[1])
		amount, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
		return &Transaction{
			ClientID:  sender,
			Sender:    sender,
			Receiver:  receiver,
			Amount:    int32(amount),
			IsBalance: false,
		}
	}

	return nil
}

// to execute a single test set with interactive menu
func (cm *ClientManager) runTestSet(testSet TestSet) {
	fmt.Printf("\n========================================\n")
	fmt.Printf("Running Test Set %d\n", testSet.SetNumber)
	fmt.Printf("Live Nodes: %v\n", testSet.LiveNodes)
	fmt.Printf("Byzantine Nodes: %v\n", testSet.Byzantine)
	fmt.Printf("Attacks: %v\n", testSet.Attacks)
	fmt.Printf("Transactions: %d\n", len(testSet.Transactions))
	fmt.Printf("========================================\n\n")

	cm.logger.Printf("Starting test set %d with %d transactions", testSet.SetNumber, len(testSet.Transactions))

	// Configure LiveNodes first
	cm.configureLiveNodes(testSet)

	// Configure Byzantine nodes
	cm.configureByzantineNodes(testSet)

	// Execute transactions in the order they appear in CSV
	// This ensures balance queries execute after all preceding transfers complete
	for idx, tx := range testSet.Transactions {
		tx.TxNum = idx + 1
		tx.TotalTx = len(testSet.Transactions)

		err := cm.executeTransaction(tx, tx.TxNum, tx.TotalTx)
		if err != nil {
			cm.logger.Printf("Client %s: Transaction failed: %v", tx.ClientID, err)
		}

		// Small delay between transactions to ensure proper ordering
		time.Sleep(100 * time.Millisecond)
	}

	fmt.Printf("\nTest Set %d execution completed\n", testSet.SetNumber)
	cm.logger.Printf("Test set %d completed", testSet.SetNumber)

	// Interactive menu after test set completion
	cm.showInteractiveMenu(testSet.SetNumber)
}

// showInteractiveMenu displays options after test set completion
func (cm *ClientManager) showInteractiveMenu(setNumber int) {
	scanner := bufio.NewScanner(os.Stdin)

	for {
		fmt.Println("\n========================================")
		fmt.Printf("Test Set %d - Options Menu\n", setNumber)
		fmt.Println("========================================")
		fmt.Println("Select an option:")
		fmt.Println("1. PrintDB")
		fmt.Println("2. PrintLog")
		fmt.Println("3. PrintStatus")
		fmt.Println("4. PrintView")
		fmt.Println("5. Continue to next test set")
		fmt.Print("\nEnter your choice (1-5): ")

		if !scanner.Scan() {
			break
		}

		choice := strings.TrimSpace(scanner.Text())

		switch choice {
		case "1":
			cm.displayPrintDB()

		case "2":
			cm.displayPrintLog()

		case "3":
			fmt.Print("Enter sequence number: ")
			if scanner.Scan() {
				seqNumStr := strings.TrimSpace(scanner.Text())
				seqNum, err := strconv.Atoi(seqNumStr)
				if err != nil {
					fmt.Printf("Invalid sequence number: %v\n", err)
					continue
				}
				cm.displayPrintStatus(int32(seqNum))
			}

		case "4":
			cm.displayPrintView()

		case "5":
			fmt.Println("\nContinuing to next test set...")
			// Reset all nodes before next test set
			cm.resetAllNodes()
			return

		default:
			fmt.Println("Invalid choice. Please enter 1-5.")
		}
	}
}

// Helper function
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	fmt.Println("=== PBFT Client Manager ===")

	// Create client manager
	cm := NewClientManager()
	cm.setupLogger()
	defer cm.logFile.Close()

	// Start client RPC server to receive replies from replicas
	fmt.Println("Starting client RPC server...")
	cm.startRPCServer()
	time.Sleep(500 * time.Millisecond) // Give server time to start

	// Connect to nodes
	fmt.Println("Connecting to nodes...")
	cm.connectToNodes()
	defer cm.closeConnections()

	// Wait for user input
	fmt.Println("\nClient ready. Commands:")
	fmt.Println("  run <test_file.csv> [test_set_number] - Run from file (test set num optional)")
	fmt.Println("  benchmark <num_transactions> [concurrency] [skew] - Run SmallBank benchmark")
	fmt.Println("  quit - Exit")

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("\n> ")
		if !scanner.Scan() {
			break
		}

		line := scanner.Text()
		parts := strings.Fields(line)

		if len(parts) == 0 {
			continue
		}

		cmd := parts[0]

		switch cmd {
		case "run":
			if len(parts) < 2 {
				fmt.Println("Usage: run <test_file.csv> [test_set_number]")
				continue
			}

			filename := parts[1]
			testSets, err := cm.parseTestCases(filename)
			if err != nil {
				fmt.Printf("Error parsing test cases: %v\n", err)
				continue
			}

			fmt.Printf("Loaded %d test sets\n", len(testSets))

			// Check if specific test set number is provided
			if len(parts) >= 3 {
				testSetNum, err := strconv.Atoi(parts[2])
				if err != nil {
					fmt.Printf("Invalid test set number: %v\n", err)
					continue
				}

				// Find the test set with matching number
				found := false
				for _, testSet := range testSets {
					if testSet.SetNumber == testSetNum {
						fmt.Printf("\nRunning Test Set %d only\n", testSetNum)
						cm.runTestSet(testSet)
						found = true
						break
					}
				}

				if !found {
					fmt.Printf("Test Set %d not found in file %s\n", testSetNum, filename)
				}
			} else {
				// Run all test sets
				for _, testSet := range testSets {
					cm.runTestSet(testSet)

					// Small delay between sets
					time.Sleep(1 * time.Second)
				}

				fmt.Println("\n=== All test sets completed ===\n")
			}

		case "benchmark":
			if len(parts) < 2 {
				fmt.Println("Usage: benchmark <num_transactions> [concurrency] [skew]")
				fmt.Println("  num_transactions: Total number of transactions to execute")
				fmt.Println("  concurrency: Number of parallel clients (default: 10)")
				fmt.Println("  skew: Access pattern 'uniform' or 'zipfian' (default: uniform)")
				fmt.Println("Example: benchmark 1000 10 uniform")
				continue
			}

			numTxn, err := strconv.Atoi(parts[1])
			if err != nil {
				fmt.Printf("Invalid transaction count: %v\n", err)
				continue
			}

			concurrency := 10
			if len(parts) > 2 {
				concurrency, _ = strconv.Atoi(parts[2])
			}

			skew := "uniform"
			if len(parts) > 3 {
				skew = parts[3]
			}

			config := BenchmarkConfig{
				NumTransactions:    numTxn,
				ConcurrencyLevel:   concurrency,
				TransactionMix:     DefaultMix(),
				AccessSkew:         skew,
				WarmupTransactions: 0,
				ReportInterval:     100,
				ZipfianS:           0.9,
				TimeoutSeconds:     7,
			}

			RunSmallBankBenchmark(cm.nodeClients, config)

		case "quit":
			fmt.Println("Exiting...")
			return

		default:
			fmt.Println("Unknown command. Try: run, benchmark, quit")
		}
	}
}
