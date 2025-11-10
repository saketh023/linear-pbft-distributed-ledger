// server implementation for PBFT nodes
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	//"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	pb "pbft-module/proto"

	"google.golang.org/grpc"
)

const (
	basePort       = 50050
	numNodes       = 7
	f              = 2 // max faulty nodes
	timerDuration  = 5 * time.Second
	maliciousDelay = 2 * time.Second // ta for timing attack
)

// status of a request in PBFT protocol
type RequestStatus string

const (
	StatusNone        RequestStatus = "X"  // No Status
	StatusPrePrepared RequestStatus = "PP" // Pre-prepared
	StatusPrepared    RequestStatus = "P"  // Prepared
	StatusCommitted   RequestStatus = "C"  // Committed
	StatusExecuted    RequestStatus = "E"  // Executed
)

// info about a client request
type RequestLog struct {
	SeqNum          int32
	View            int32
	Request         *pb.ClientRequest
	Status          RequestStatus
	PrePrepare      *pb.PrePrepare
	Prepares        []*pb.Prepare
	Commits         []*pb.Commit
	PreparedProof   bool
	ExecutionResult string // "success", "failed", or empty if not executed
}

// Node represents a PBFT replica node
type Node struct {
	pb.UnimplementedPBFTServiceServer
	id                  int32
	view                int32
	seqNum              int32
	db                  map[string]int32 // client balances
	requestLog          map[int32]*RequestLog
	readOnlyLog         []*pb.ClientRequest                // Log of read-only requests (no sequence number)
	viewChangeLog       map[int32]map[int32]*pb.ViewChange // view -> replicaID -> ViewChange
	newViewLog          []*pb.NewView
	logger              *log.Logger
	logFile             *os.File
	mu                  sync.RWMutex
	peers               map[int32]pb.PBFTServiceClient
	isByzantine         bool
	attackType          string
	darkTargets         map[int32]bool
	equivocTargets      map[int32]bool
	requestTimers       map[int32]*time.Timer        // seqNum -> timer for each request
	pendingRequests     map[string]*time.Timer       // requestDigest -> timer for backups waiting for pre-prepare
	pendingReqStore     map[string]*pb.ClientRequest // requestDigest -> actual request (for view change recovery)
	bufferedPrePrepares []*pb.PrePrepare             // Buffer for pre-prepares from future views
	viewChangeTimer     *time.Timer
	timerTimeout        time.Duration
	viewChangeActive    bool
	isLive              bool             // Whether this node is in LiveNodes list
	processedReqs       map[string]int32 // requestDigest -> seqNum (for deduplication)
}

// create a new PBFT node
func NewNode(id int32) *Node {
	node := &Node{
		id:                  id,
		view:                1,
		seqNum:              0,
		db:                  make(map[string]int32),
		requestLog:          make(map[int32]*RequestLog),
		readOnlyLog:         make([]*pb.ClientRequest, 0),
		viewChangeLog:       make(map[int32]map[int32]*pb.ViewChange),
		newViewLog:          make([]*pb.NewView, 0),
		peers:               make(map[int32]pb.PBFTServiceClient),
		isByzantine:         false,
		darkTargets:         make(map[int32]bool),
		equivocTargets:      make(map[int32]bool),
		requestTimers:       make(map[int32]*time.Timer),
		pendingRequests:     make(map[string]*time.Timer),
		pendingReqStore:     make(map[string]*pb.ClientRequest), // pending requests for view change
		bufferedPrePrepares: make([]*pb.PrePrepare, 0),          // Initialize buffer for future-view pre-prepares
		timerTimeout:        timerDuration,
		viewChangeActive:    false,
		isLive:              true,                   // Default to live (set to false for non-live nodes)
		processedReqs:       make(map[string]int32), // Initialize deduplication map
	}

	// Initialize all client balances to 10 units
	for _, client := range []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"} {
		node.db[client] = 10
	}

	return node
}

// initialize log file for this node while clearing previous log
func (n *Node) setupLogger() {
	logFileName := fmt.Sprintf("node%d.log", n.id)
	os.Remove(logFileName) // Clear previous log

	var err error
	n.logFile, err = os.OpenFile(logFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		panic(fmt.Sprintf("Failed to open log file: %v", err))
	}

	multiWriter := io.MultiWriter(n.logFile, os.Stdout)
	n.logger = log.New(multiWriter, fmt.Sprintf("[Node%d] ", n.id), log.LstdFlags)
	n.logger.Printf("Node %d initialized with view %d", n.id, n.view)
}

// establishes gRPC connections to all other nodes
func (n *Node) connectToPeers() {
	maxRetries := 3
	retryDelay := 1 * time.Second

	for i := int32(1); i <= numNodes; i++ {
		if i == n.id {
			continue
		}

		addr := fmt.Sprintf("localhost:%d", basePort+i)
		var conn *grpc.ClientConn
		var err error

		// Retry connection attempts
		for attempt := 1; attempt <= maxRetries; attempt++ {
			conn, err = grpc.Dial(addr, grpc.WithInsecure(), grpc.WithBlock(), grpc.WithTimeout(2*time.Second))
			if err == nil {
				// connection successful
				n.peers[i] = pb.NewPBFTServiceClient(conn)
				n.logger.Printf("Connected to peer node %d", i)
				break
			}

			// connection failed
			if attempt < maxRetries {
				n.logger.Printf("Failed to connect to peer %d (attempt %d/%d): %v, retrying...", i, attempt, maxRetries, err)
				time.Sleep(retryDelay)
			} else {
				n.logger.Printf("Failed to connect to peer %d after %d attempts: %v", i, maxRetries, err)
			}
		}
	}
}

// computes SHA-256 hash of client request
func (n *Node) computeDigest(req *pb.ClientRequest) string {
	data := fmt.Sprintf("%s:%s:%s:%d:%d:%d",
		req.ClientId, req.Sender, req.Receiver, req.Amount, req.RequestType, req.Timestamp)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// to check if this node is the primary for current view
func (n *Node) isPrimary() bool {
	return n.view%numNodes == n.id%numNodes
}

// returns the primary node ID for current view
func (n *Node) getPrimary() int32 {
	return n.view % numNodes
}

// creates a simple signature
func (n *Node) sign(data string) string {
	if n.isByzantine && n.attackType == "sign" {
		return "INVALID_SIGNATURE" // Invalid signature attack
	}
	return fmt.Sprintf("SIG_%d_%s", n.id, data[:min(8, len(data))])
}

// verifySignature verifies message signature
func (n *Node) verifySignature(signature string) bool {
	if signature == "INVALID_SIGNATURE" {
		n.logger.Printf("Invalid signature detected")
		return false
	}
	return true
}

// handles incoming client requests (RPC handler)
func (n *Node) SendClientRequest(ctx context.Context, req *pb.ClientRequest) (*pb.Reply, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting client request")
		n.mu.Unlock()
		return &pb.Reply{Success: false, Message: "Node is not live"}, nil
	}

	n.logger.Printf("Received client request from %s: type=%v, sender=%s, receiver=%s, amount=%d",
		req.ClientId, req.RequestType, req.Sender, req.Receiver, req.Amount)

	// Verify signature
	if !n.verifySignature(req.Signature) {
		n.logger.Printf("Invalid signature in client request from %s", req.ClientId)
		n.mu.Unlock()
		return &pb.Reply{Success: false, Message: "Invalid signature"}, nil
	}

	// Handle read only/balance request
	if req.RequestType == pb.RequestType_BALANCE {
		reply, err := n.handleReadOnlyRequest(req)
		n.mu.Unlock()
		return reply, err
	}

	// For write requests, forward to primary if not primary
	if !n.isPrimary() {
		n.logger.Printf("Not primary, forwarding request to primary %d", n.getPrimary())

		// Start a timer for this request
		// this timer will trigger view change if primary doesn't send pre-prepare
		reqDigest := n.computeDigest(req)

		// Cancel existing timer for this request if any
		if timer, exists := n.pendingRequests[reqDigest]; exists {
			timer.Stop()
		}

		// Store the request for potential view change recovery
		n.pendingReqStore[reqDigest] = req

		// Start new timer
		n.pendingRequests[reqDigest] = time.AfterFunc(n.timerTimeout, func() {
			n.handlePendingRequestTimeout(reqDigest)
		})

		n.logger.Printf("Backup: Started timer for pending request (digest=%s..., timeout=%v)", reqDigest[:8], n.timerTimeout)

		n.mu.Unlock()
		return n.forwardToPrimary(req)
	}

	currentView := n.view
	nodeID := n.id

	// Release lock before starting PBFT protocol
	n.mu.Unlock()

	// Primary starts PBFT protocol here
	n.startPBFTProtocol(req)

	// Return acknowledgment sent after execution
	return &pb.Reply{
		View:      currentView,
		ReplicaId: nodeID,
		ClientId:  req.ClientId,
		Success:   false,
		Message:   "Request received and processing",
	}, nil
}

// process balance queries
func (n *Node) handleReadOnlyRequest(req *pb.ClientRequest) (*pb.Reply, error) {
	// Check for Byzantine behavior on read-only requests
	if n.isByzantine {
		switch n.attackType {
		case "crash":
			n.logger.Printf("Byzantine: Not replying to read-only request (crash)")
			return nil, fmt.Errorf("node crashed")
		case "time":
			n.logger.Printf("Byzantine: Delaying reply by %v (timing attack)", maliciousDelay)
			time.Sleep(maliciousDelay)
		case "sign":
			// Invalid signature already handled in verifySignature
		}
	}

	balance := n.db[req.Sender]
	n.logger.Printf("Read-only: Balance of %s = %d", req.Sender, balance)

	// log read-only request
	n.readOnlyLog = append(n.readOnlyLog, req)

	return &pb.Reply{
		View:      n.view,
		ReplicaId: n.id,
		ClientId:  req.ClientId,
		Success:   true,
		Balance:   balance,
		Message:   fmt.Sprintf("Balance: %d", balance),
		Signature: n.sign(fmt.Sprintf("balance_%s_%d", req.Sender, balance)),
	}, nil
}

// forward client request to primary node
func (n *Node) forwardToPrimary(req *pb.ClientRequest) (*pb.Reply, error) {
	primaryID := n.getPrimary()
	if client, ok := n.peers[primaryID]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return client.SendClientRequest(ctx, req)
	}
	return &pb.Reply{Success: false, Message: "Cannot reach primary"}, nil
}

// initiates PBFT consensus as primary
func (n *Node) startPBFTProtocol(req *pb.ClientRequest) {
	n.mu.Lock()

	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("Byzantine primary: Not starting protocol (crash attack)")
		n.mu.Unlock()
		return
	}

	reqDigest := n.computeDigest(req)

	// Check if this request has already been processed or is being processed
	if existingSeq, exists := n.processedReqs[reqDigest]; exists {
		n.logger.Printf("Primary: Duplicate request detected (digest=%s, already at seq=%d), ignoring",
			reqDigest[:8], existingSeq)
		n.mu.Unlock()
		return
	}

	// Assign sequence number
	n.seqNum++
	seqNum := n.seqNum

	// Mark this request as being processed
	n.processedReqs[reqDigest] = seqNum

	n.logger.Printf("Primary: Starting PBFT for request from %s with seq=%d", req.ClientId, seqNum)

	// Create request log entry
	reqLog := &RequestLog{
		SeqNum:   seqNum,
		View:     n.view,
		Request:  req,
		Status:   StatusPrePrepared,
		Prepares: make([]*pb.Prepare, 0),
		Commits:  make([]*pb.Commit, 0),
	}
	n.requestLog[seqNum] = reqLog

	// Create and send pre-prepare message
	prePrepare := &pb.PrePrepare{
		View:      n.view,
		SeqNum:    seqNum,
		Request:   req,
		Signature: n.sign(fmt.Sprintf("pp_%d_%d", n.view, seqNum)),
	}
	reqLog.PrePrepare = prePrepare

	n.logger.Printf("PREPREPARE - %d %d", prePrepare.SeqNum, prePrepare.View, prePrepare.Request.ClientId, prePrepare.Request.Sender, prePrepare.Request.Receiver)

	n.logger.Printf("Primary: Sending pre-prepare for seq=%d to all backups", seqNum)

	// Handle equivocation attack
	if n.isByzantine && n.attackType == "equivocation" {
		n.mu.Unlock()
		n.handleEquivocation(prePrepare)
		return
	}

	// Handle timing attack
	shouldDelay := n.isByzantine && n.attackType == "time"
	if shouldDelay {
		n.logger.Printf("Byzantine: Delaying pre-prepare by %v", maliciousDelay)
	}

	// Release lock before making RPC calls
	n.mu.Unlock()

	if shouldDelay {
		time.Sleep(maliciousDelay)
	}

	// Multicast pre-prepare to all backups
	n.multicastPrePrepare(prePrepare)
}

// implements equivocation attack
func (n *Node) handleEquivocation(prePrepare *pb.PrePrepare) {
	n.logger.Printf("Byzantine: Performing equivocation attack")

	// create two conflicting pre-prepares with consecutive sequence numbers
	pp1 := &pb.PrePrepare{
		View:      prePrepare.View,
		SeqNum:    prePrepare.SeqNum,
		Request:   prePrepare.Request,
		Signature: n.sign(fmt.Sprintf("pp_%d_%d", prePrepare.View, prePrepare.SeqNum)),
	}

	pp2 := &pb.PrePrepare{
		View:      prePrepare.View,
		SeqNum:    prePrepare.SeqNum + 1,
		Request:   prePrepare.Request,
		Signature: n.sign(fmt.Sprintf("pp_%d_%d", prePrepare.View, prePrepare.SeqNum+1)),
	}

	// Send pp1 to equivocation targets, pp2 to others
	for peerID, client := range n.peers {

		if n.darkTargets[peerID] {
			n.logger.Printf("Byzantine: Not sending to dark target n%d (equivocation+dark)", peerID)
			continue
		}

		var toSend *pb.PrePrepare
		if n.equivocTargets[peerID] {
			toSend = pp1
			n.logger.Printf("Byzantine: Sending pp with seq=%d to equivoc target n%d", pp1.SeqNum, peerID)
		} else {
			toSend = pp2
			n.logger.Printf("Byzantine: Sending pp with seq=%d to non-target n%d", pp2.SeqNum, peerID)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		client.SendPrePrepare(ctx, toSend)
		cancel()
	}
}

// multicastPrePrepare sends pre-prepare to all backup nodes
func (n *Node) multicastPrePrepare(pp *pb.PrePrepare) {
	for peerID, client := range n.peers {

		if n.isByzantine && n.darkTargets[peerID] {
			n.logger.Printf("Byzantine: Not sending pre-prepare to dark target n%d", peerID)
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := client.SendPrePrepare(ctx, pp)
		if err != nil {
			n.logger.Printf("Failed to send pre-prepare to peer %d: %v", peerID, err)
		}
		cancel()
	}
}

// SendPrePrepare handles incoming pre-prepare messages (RPC handler)
func (n *Node) SendPrePrepare(ctx context.Context, pp *pb.PrePrepare) (*pb.Empty, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting pre-prepare")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.logger.Printf("Received pre-prepare: view=%d, seq=%d, from primary", pp.View, pp.SeqNum)

	// Check if pre-prepare is from a future view
	if pp.View > n.view {
		n.logger.Printf("Pre-prepare from future view %d (current=%d), buffering for later processing", pp.View, n.view)
		n.bufferedPrePrepares = append(n.bufferedPrePrepares, pp)
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Verify pre-prepare
	if !n.verifyPrePrepare(pp) {
		n.logger.Printf("Invalid pre-prepare rejected")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Stop pending request timer if this is a backup (pre-prepare received from primary)
	if !n.isPrimary() && pp.Request != nil {
		reqDigest := n.computeDigest(pp.Request)
		if timer, exists := n.pendingRequests[reqDigest]; exists {
			timer.Stop()
			delete(n.pendingRequests, reqDigest)
			n.logger.Printf("Backup: Stopped pending request timer (digest=%s...), pre-prepare received", reqDigest[:8])
		}
		// Also remove from pending request store
		if _, exists := n.pendingReqStore[reqDigest]; exists {
			delete(n.pendingReqStore, reqDigest)
			n.logger.Printf("Backup: Removed pending request from store (digest=%s...)", reqDigest[:8])
		}
	}

	// Start request timer for this sequence number (if not primary)
	if !n.isPrimary() {
		n.startRequestTimer(pp.SeqNum)
	}

	// Log the pre-prepare
	var shouldSendCommit bool
	var shouldTryExecute bool
	var reqLog *RequestLog
	if existingLog, exists := n.requestLog[pp.SeqNum]; exists {
		existingLog.Request = pp.Request
		existingLog.PrePrepare = pp
		existingLog.View = pp.View

		wasCommitted := (existingLog.Status == StatusCommitted)

		// Update status only if not already committed or executed
		if existingLog.Status != StatusCommitted && existingLog.Status != StatusExecuted {
			existingLog.Status = StatusPrePrepared
		}
		reqLog = existingLog

		// If we already have prepared status (collected prepares), send commit
		if existingLog.PreparedProof {
			shouldSendCommit = true
			n.logger.Printf("Pre-prepare filled placeholder for seq=%d, now sending commit", pp.SeqNum)
		}

		// If placeholder already had committed status, try to execute
		if wasCommitted {
			shouldTryExecute = true
			n.logger.Printf("Pre-prepare filled committed placeholder for seq=%d, triggering execution", pp.SeqNum)
		}
	} else {
		// Create new entry
		reqLog = &RequestLog{
			SeqNum:     pp.SeqNum,
			View:       pp.View,
			Request:    pp.Request,
			Status:     StatusPrePrepared,
			PrePrepare: pp,
			Prepares:   make([]*pb.Prepare, 0),
			Commits:    make([]*pb.Commit, 0),
		}
		n.requestLog[pp.SeqNum] = reqLog
	}

	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("Byzantine backup: Not sending prepare (crash attack)")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.mu.Unlock()

	n.sendPrepare(pp)

	if shouldSendCommit && reqLog != nil {
		n.sendCommit(reqLog)
	}

	if shouldTryExecute && reqLog != nil {
		n.executeRequest(reqLog)
	}

	return &pb.Empty{}, nil
}

// to validate a pre-prepare message
func (n *Node) verifyPrePrepare(pp *pb.PrePrepare) bool {
	// Check view matches
	if pp.View != n.view {
		n.logger.Printf("Pre-prepare view mismatch: got %d, expected %d", pp.View, n.view)
		return false
	}

	if !n.verifySignature(pp.Signature) {
		return false
	}

	primaryID := n.getPrimary()
	n.logger.Printf("Verified pre-prepare from primary %d", primaryID)

	return true
}

// sendPrepare sends prepare message to primary (collector in Linear PBFT)
func (n *Node) sendPrepare(pp *pb.PrePrepare) {
	digest := n.computeDigest(pp.Request)
	prepare := &pb.Prepare{
		View:          n.view,
		SeqNum:        pp.SeqNum,
		RequestDigest: digest,
		ReplicaId:     n.id,
		Signature:     n.sign(fmt.Sprintf("prep_%d_%d", n.view, pp.SeqNum)),
	}

	n.logger.Printf("Sending prepare for seq=%d to primary (collector)", pp.SeqNum)

	// Send to primary
	primaryID := n.getPrimary()
	if client, ok := n.peers[primaryID]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := client.SendPrepare(ctx, prepare)
		if err != nil {
			n.logger.Printf("Failed to send prepare to primary: %v", err)
		}
		cancel()
	}
}

// SendPrepare handles incoming prepare messages (RPC handler - for primary/collector)
func (n *Node) SendPrepare(ctx context.Context, prep *pb.Prepare) (*pb.Empty, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting prepare")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.logger.Printf("Received prepare: view=%d, seq=%d, from replica %d", prep.View, prep.SeqNum, prep.ReplicaId)

	// Verify prepare
	if !n.verifySignature(prep.Signature) {
		n.logger.Printf("Invalid prepare signature from replica %d", prep.ReplicaId)
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Store prepare message and check if we need to broadcast
	var shouldBroadcast bool
	var reqLog *RequestLog
	if reqLogEntry, exists := n.requestLog[prep.SeqNum]; exists {
		reqLogEntry.Prepares = append(reqLogEntry.Prepares, prep)
		n.logger.Printf("Stored prepare for seq=%d, total prepares: %d", prep.SeqNum, len(reqLogEntry.Prepares))

		// Check if we have enough prepares (2f = 4 for f=2)
		if len(reqLogEntry.Prepares) >= 2*f && !reqLogEntry.PreparedProof {
			reqLogEntry.PreparedProof = true
			reqLogEntry.Status = StatusPrepared
			shouldBroadcast = n.isPrimary() && (!n.isByzantine || n.attackType != "crash")
			reqLog = reqLogEntry
			n.logger.Printf("Prepared state reached for seq=%d with %d prepares", prep.SeqNum, len(reqLogEntry.Prepares))
		}
	}

	// Release lock before making RPC calls to avoid deadlock
	n.mu.Unlock()

	// Broadcast collected prepares if needed (primary only, outside lock)
	if shouldBroadcast && reqLog != nil {
		n.broadcastCollectedPrepares(reqLog)
	}

	return &pb.Empty{}, nil
}

// called when node reaches prepared state (has 2f prepares)
func (n *Node) handlePreparedState(reqLog *RequestLog) {
	reqLog.PreparedProof = true
	reqLog.Status = StatusPrepared
	n.logger.Printf("Prepared state reached for seq=%d with %d prepares", reqLog.SeqNum, len(reqLog.Prepares))

	// Primary (collector): collect and broadcast prepares
	if n.isPrimary() {
		// Check for crash attack
		if n.isByzantine && n.attackType == "crash" {
			n.logger.Printf("Byzantine primary: Not broadcasting collected prepares (crash)")
			return
		}

		n.broadcastCollectedPrepares(reqLog)
	}
}

// broadcastCollectedPrepares sends collected prepare messages to all replicas (Linear PBFT)
func (n *Node) broadcastCollectedPrepares(reqLog *RequestLog) {
	digest := n.computeDigest(reqLog.Request)
	collectedPrep := &pb.CollectedPrepare{
		View:          n.view,
		SeqNum:        reqLog.SeqNum,
		RequestDigest: digest,
		Prepares:      reqLog.Prepares,
		Signature:     n.sign(fmt.Sprintf("coll_prep_%d_%d", n.view, reqLog.SeqNum)),
	}

	n.logger.Printf("Primary: Broadcasting collected prepares for seq=%d to all replicas", reqLog.SeqNum)

	for peerID, client := range n.peers {
		// In-dark attack
		if n.isByzantine && n.darkTargets[peerID] {
			n.logger.Printf("Byzantine: Not sending collected prepares to dark target n%d", peerID)
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := client.SendCollectedPrepare(ctx, collectedPrep)
		if err != nil {
			n.logger.Printf("Failed to send collected prepares to peer %d: %v", peerID, err)
		}
		cancel()
	}

	// Primary also sends commit
	n.sendCommit(reqLog)
}

// handles incoming collected prepare messages (RPC handler)
func (n *Node) SendCollectedPrepare(ctx context.Context, cp *pb.CollectedPrepare) (*pb.Empty, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting collected prepare")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.logger.Printf("Received collected prepares: view=%d, seq=%d, count=%d", cp.View, cp.SeqNum, len(cp.Prepares))

	// Verify collected prepares
	if !n.verifySignature(cp.Signature) {
		n.logger.Printf("Invalid collected prepare signature")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Check we have at least 2f valid prepares
	if len(cp.Prepares) < 2*f {
		n.logger.Printf("Insufficient prepares in collected message: got %d, need %d", len(cp.Prepares), 2*f)
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Update request log - create entry if it doesn't exist yet
	var shouldSendCommit bool
	var reqLog *RequestLog
	reqLogEntry, exists := n.requestLog[cp.SeqNum]
	if !exists {
		// Create placeholder entry - will be filled when PrePrepare arrives
		// Byzantine crash node should not mark as Prepared
		placeholderStatus := StatusPrepared
		if n.isByzantine && n.attackType == "crash" {
			placeholderStatus = StatusPrePrepared // Will stay at PP
		}

		reqLogEntry = &RequestLog{
			Request:       nil,
			SeqNum:        cp.SeqNum,
			Status:        placeholderStatus,
			PreparedProof: true,
			Prepares:      cp.Prepares,
			Commits:       make([]*pb.Commit, 0),
		}
		n.requestLog[cp.SeqNum] = reqLogEntry
		n.logger.Printf("Created placeholder request log for seq=%d (CollectedPrepare arrived before PrePrepare)", cp.SeqNum)
	} else {
		reqLogEntry.Prepares = cp.Prepares
		reqLogEntry.PreparedProof = true

		if !(n.isByzantine && n.attackType == "crash") {
			reqLogEntry.Status = StatusPrepared
		}
	}

	shouldSendCommit = true
	reqLog = reqLogEntry

	// Check for Byzantine crash attack - don't send commit
	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("Byzantine backup: Not sending commit (crash attack)")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Release lock before making RPC call to avoid deadlock
	n.mu.Unlock()

	// Send commit message to primary (collector)
	if shouldSendCommit && reqLog != nil {
		n.sendCommit(reqLog)
	}

	return &pb.Empty{}, nil
}

// sendCommit sends commit message to primary (collector)
func (n *Node) sendCommit(reqLog *RequestLog) {
	if reqLog.Request == nil {
		n.logger.Printf("Skipping commit for seq=%d - request not yet received", reqLog.SeqNum)
		return
	}

	digest := n.computeDigest(reqLog.Request)
	commit := &pb.Commit{
		View:          n.view,
		SeqNum:        reqLog.SeqNum,
		RequestDigest: digest,
		ReplicaId:     n.id,
		Signature:     n.sign(fmt.Sprintf("commit_%d_%d", n.view, reqLog.SeqNum)),
	}

	n.logger.Printf("Sending commit for seq=%d to primary (collector)", reqLog.SeqNum)

	// Send to primary (collector)
	primaryID := n.getPrimary()

	// If this node is the primary, handle commit locally
	if n.id == primaryID {
		n.SendCommit(context.Background(), commit)
		return
	}

	// Otherwise send via RPC
	if client, ok := n.peers[primaryID]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := client.SendCommit(ctx, commit)
		if err != nil {
			n.logger.Printf("Failed to send commit to primary: %v", err)
		}
		cancel()
	}
}

// SendCommit handles incoming commit messages (RPC handler - for primary/collector)
func (n *Node) SendCommit(ctx context.Context, commit *pb.Commit) (*pb.Empty, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting commit")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.logger.Printf("Received commit: view=%d, seq=%d, from replica %d", commit.View, commit.SeqNum, commit.ReplicaId)

	// Verify commit
	if !n.verifySignature(commit.Signature) {
		n.logger.Printf("Invalid commit signature from replica %d", commit.ReplicaId)
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	var shouldBroadcast bool
	var reqLog *RequestLog
	if reqLogEntry, exists := n.requestLog[commit.SeqNum]; exists {
		reqLogEntry.Commits = append(reqLogEntry.Commits, commit)
		n.logger.Printf("Stored commit for seq=%d, total commits: %d", commit.SeqNum, len(reqLogEntry.Commits))

		// Check if we have enough commits (2f+1 = 5 for f=2)
		if len(reqLogEntry.Commits) >= 2*f+1 {
			if reqLogEntry.Status != StatusCommitted && reqLogEntry.Status != StatusExecuted {
				// Byzantine crash node should not update status to Committed
				if !(n.isByzantine && n.attackType == "crash") {
					reqLogEntry.Status = StatusCommitted
				}
				shouldBroadcast = n.isPrimary()
				reqLog = reqLogEntry
				n.logger.Printf("Committed state reached for seq=%d with %d commits", commit.SeqNum, len(reqLogEntry.Commits))
			}
		}
	}

	n.mu.Unlock()

	if shouldBroadcast && reqLog != nil {
		n.broadcastCollectedCommits(reqLog)
	}

	return &pb.Empty{}, nil
}

// handleCommittedState is called when node has 2f+1 commits
func (n *Node) handleCommittedState(reqLog *RequestLog) {
	if reqLog.Status == StatusCommitted || reqLog.Status == StatusExecuted {
		return // Already committed
	}

	reqLog.Status = StatusCommitted
	n.logger.Printf("Committed state reached for seq=%d with %d commits", reqLog.SeqNum, len(reqLog.Commits))

	// Primary (collector): broadcast collected commits
	if n.isPrimary() {
		n.broadcastCollectedCommits(reqLog)
	}
}

// broadcastCollectedCommits sends collected commit messages to all replicas
func (n *Node) broadcastCollectedCommits(reqLog *RequestLog) {
	digest := n.computeDigest(reqLog.Request)
	collectedCommit := &pb.CollectedCommit{
		View:          n.view,
		SeqNum:        reqLog.SeqNum,
		RequestDigest: digest,
		Commits:       reqLog.Commits,
		Signature:     n.sign(fmt.Sprintf("coll_commit_%d_%d", n.view, reqLog.SeqNum)),
	}

	n.logger.Printf("Primary: Broadcasting collected commits for seq=%d to all replicas", reqLog.SeqNum)

	for peerID, client := range n.peers {
		if n.isByzantine && n.darkTargets[peerID] {
			n.logger.Printf("Byzantine: Not sending collected commits to dark target n%d", peerID)
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := client.SendCollectedCommit(ctx, collectedCommit)
		if err != nil {
			n.logger.Printf("Failed to send collected commits to peer %d: %v", peerID, err)
		}
		cancel()
	}

	n.executeRequest(reqLog)
}

// handle incoming collected commit messages (RPC handler)
func (n *Node) SendCollectedCommit(ctx context.Context, cc *pb.CollectedCommit) (*pb.Empty, error) {
	n.mu.Lock()

	// Reject if node is not live
	if !n.isLive {
		n.logger.Printf("Node is not live, rejecting collected commit")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	n.logger.Printf("Received collected commits: view=%d, seq=%d, count=%d", cc.View, cc.SeqNum, len(cc.Commits))

	// Verify collected commits
	if !n.verifySignature(cc.Signature) {
		n.logger.Printf("Invalid collected commit signature")
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Check if there are at least 2f+1 commits
	if len(cc.Commits) < 2*f+1 {
		n.logger.Printf("Insufficient commits in collected message: got %d, need %d", len(cc.Commits), 2*f+1)
		n.mu.Unlock()
		return &pb.Empty{}, nil
	}

	// Update request log and get reference
	var reqLog *RequestLog
	if reqLogEntry, exists := n.requestLog[cc.SeqNum]; exists {
		// Update existing entry
		reqLogEntry.Commits = cc.Commits

		// Byzantine crash node should not update status to Committed
		// (it never reached Prepared since it didn't send prepare/commit)
		if !(n.isByzantine && n.attackType == "crash") {
			reqLogEntry.Status = StatusCommitted
		}
		reqLog = reqLogEntry
	} else {
		// Create placeholder if it doesn't exist yet (CollectedCommit arrived before PrePrepare/CollectedPrepare)
		placeholderStatus := StatusCommitted
		if n.isByzantine && n.attackType == "crash" {
			placeholderStatus = StatusPrePrepared // Will stay at PP
		}

		reqLog = &RequestLog{
			SeqNum:  cc.SeqNum,
			Request: nil,
			Status:  placeholderStatus,
			View:    cc.View,
			Commits: cc.Commits,
		}
		n.requestLog[cc.SeqNum] = reqLog
		n.logger.Printf("Created placeholder request log for seq=%d (CollectedCommit arrived before PrePrepare)", cc.SeqNum)
	}

	n.mu.Unlock()

	n.executeRequest(reqLog)

	return &pb.Empty{}, nil
}

// to execute a committed request
func (n *Node) executeRequest(reqLog *RequestLog) {
	n.mu.Lock()

	if reqLog.Status == StatusExecuted {
		n.mu.Unlock()
		return // Already executed
	}

	if reqLog.Request == nil {
		n.mu.Unlock()
		return
	}

	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("Byzantine crash node: Not executing seq=%d (crash attack)", reqLog.SeqNum)
		n.mu.Unlock()
		return
	}

	// Check if all previous requests have been executed
	for i := int32(1); i < reqLog.SeqNum; i++ {
		if prevLog, exists := n.requestLog[i]; exists {
			if prevLog.Status != StatusExecuted {
				n.logger.Printf("Cannot execute seq=%d yet, waiting for seq=%d to execute", reqLog.SeqNum, i)
				n.mu.Unlock()
				return
			}
		}
	}

	n.logger.Printf("Executing request seq=%d: %s -> %s, amount=%d",
		reqLog.SeqNum, reqLog.Request.Sender, reqLog.Request.Receiver, reqLog.Request.Amount)

	// Execute transfer
	req := reqLog.Request
	executionResult := "success"
	if req.RequestType == pb.RequestType_TRANSFER {
		senderBalance := n.db[req.Sender]
		if senderBalance >= req.Amount {
			n.db[req.Sender] -= req.Amount
			n.db[req.Receiver] += req.Amount
			n.logger.Printf("Transfer successful: %s (bal=%d) -> %s (bal=%d), amount=%d",
				req.Sender, n.db[req.Sender], req.Receiver, n.db[req.Receiver], req.Amount)
			executionResult = "success"
		} else {
			n.logger.Printf("Transfer failed: insufficient balance for %s (has %d, needs %d)",
				req.Sender, senderBalance, req.Amount)
			executionResult = "failed"
		}
	}

	reqLog.Status = StatusExecuted
	reqLog.ExecutionResult = executionResult
	n.logger.Printf("Request seq=%d executed with result: %s", reqLog.SeqNum, executionResult)

	// Stop timer for this request
	if timer, exists := n.requestTimers[reqLog.SeqNum]; exists {
		timer.Stop()
		delete(n.requestTimers, reqLog.SeqNum)
		n.logger.Printf("Stopped timer for executed seq=%d", reqLog.SeqNum)
	}

	clientID := req.ClientId
	currentView := n.view
	replicaID := n.id

	n.mu.Unlock()

	// Send reply to client (using ClientService RPC)
	n.sendReplyToClient(clientID, currentView, replicaID, executionResult == "success", executionResult)

	// Try to execute subsequent requests
	n.tryExecuteNext(reqLog.SeqNum + 1)
}

// sendReplyToClient sends execution reply to client
func (n *Node) sendReplyToClient(clientID string, view int32, replicaID int32, success bool, message string) {

	if n.isByzantine {
		switch n.attackType {
		case "crash":
			n.logger.Printf("Byzantine: Not sending reply to client %s (crash)", clientID)
			return
		case "time":
			n.logger.Printf("Byzantine: Delaying reply by %v (timing attack)", maliciousDelay)
			time.Sleep(maliciousDelay)
		case "sign":
			// Send invalid signature
			n.logger.Printf("Byzantine: Sending reply with invalid signature (sign attack)")
		}
	}

	reply := &pb.Reply{
		View:      view,
		ReplicaId: replicaID,
		ClientId:  clientID,
		Success:   success,
		Message:   message,
		Signature: n.sign(fmt.Sprintf("reply_%s_%s", clientID, message)),
	}

	// Connect to client RPC server
	clientAddr := fmt.Sprintf("localhost:%d", 50060) // Client RPC port
	conn, err := grpc.Dial(clientAddr, grpc.WithInsecure(), grpc.WithTimeout(2*time.Second))
	if err != nil {
		n.logger.Printf("Failed to connect to client RPC server: %v", err)
		return
	}
	defer conn.Close()

	clientService := pb.NewClientServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = clientService.SendReply(ctx, reply)
	if err != nil {
		n.logger.Printf("Failed to send reply to client %s: %v", clientID, err)
	} else {
		n.logger.Printf("Sent reply to client %s: success=%v, message=%s", clientID, success, message)
	}
}

// attempt to execute the next sequential request
func (n *Node) tryExecuteNext(nextSeq int32) {
	n.mu.Lock()
	var reqLog *RequestLog
	if reqLogEntry, exists := n.requestLog[nextSeq]; exists {
		if reqLogEntry.Status == StatusCommitted {
			reqLog = reqLogEntry
		}
	}
	n.mu.Unlock()

	if reqLog != nil {
		n.executeRequest(reqLog)
	}
}

// to handle incoming view-change messages (RPC handler)
func (n *Node) SendViewChange(ctx context.Context, vc *pb.ViewChange) (*pb.Empty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.logger.Printf("Received view-change: new_view=%d, from replica %d, prepared count=%d",
		vc.NewView, vc.ReplicaId, len(vc.Prepared))

	// Store view-change message in the map structure
	if _, exists := n.viewChangeLog[vc.NewView]; !exists {
		n.viewChangeLog[vc.NewView] = make(map[int32]*pb.ViewChange)
	}
	n.viewChangeLog[vc.NewView][vc.ReplicaId] = vc

	count := len(n.viewChangeLog[vc.NewView])
	n.logger.Printf("Collected %d view-change messages for view %d", count, vc.NewView)

	// If this node is the new primary and has 2f+1 view-changes
	newPrimary := vc.NewView % numNodes
	if n.id == newPrimary && count >= 2*f+1 {
		// Release lock and handle new-view in a separate goroutine to avoid blocking
		go n.handleNewViewAsPrimary(vc.NewView)
	} else if n.id != newPrimary && count >= 2*f+1 {
		if n.isByzantine && n.attackType == "crash" {
			n.logger.Printf("Byzantine crash node: Not starting view-change timer (crash attack)")
			return &pb.Empty{}, nil
		}

		if n.viewChangeTimer == nil || vc.NewView > n.view {
			// Stop any existing timer
			if n.viewChangeTimer != nil {
				n.viewChangeTimer.Stop()
			}

			targetView := vc.NewView
			n.viewChangeTimer = time.AfterFunc(n.timerTimeout, func() {
				n.mu.Lock()
				if n.view < targetView {
					n.logger.Printf("TIMEOUT: View-change timer expired for view %d, no new-view received, initiating view change to view %d",
						targetView, targetView+1)
					n.mu.Unlock()
					n.initiateViewChange()
				} else {
					n.mu.Unlock()
				}
			})
			n.logger.Printf("Non-primary: Started view-change timer for view %d (timeout=%v)", vc.NewView, n.timerTimeout)
		}
	}

	return &pb.Empty{}, nil
}

// create and send new-view message
func (n *Node) handleNewViewAsPrimary(newView int32) {
	n.mu.Lock()

	// Check for crash attack
	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("Byzantine primary: Not sending new-view message (crash attack)")
		n.mu.Unlock()
		return
	}

	n.logger.Printf("New primary for view %d: creating new-view message", newView)

	// Collect view-change messages for new view
	viewChanges := make([]*pb.ViewChange, 0)
	if vcMap, exists := n.viewChangeLog[newView]; exists {
		for _, vc := range vcMap {
			viewChanges = append(viewChanges, vc)
		}
	}

	// create pre-prepares for prepared requests (min-s = 0 since no checkpointing)
	prePrepares := make([]*pb.PrePrepare, 0)
	preparedReqs := make(map[int32]*pb.ClientRequest)

	// collect all prepared requests from view-changes
	for _, vc := range viewChanges {
		for _, prep := range vc.Prepared {
			if _, exists := preparedReqs[prep.SeqNum]; !exists {
				if reqLog, ok := n.requestLog[prep.SeqNum]; ok {
					if reqLog.Request != nil {
						preparedReqs[prep.SeqNum] = reqLog.Request
					} else {
						n.logger.Printf("WARNING: Skipping seq=%d in new-view (Request is nil)", prep.SeqNum)
					}
				}
			}
		}
	}

	// collect pending unprepared requests from view-changes
	pendingReqs := make(map[string]*pb.ClientRequest) // digest -> request
	for _, vc := range viewChanges {
		for _, pendingReq := range vc.Pending {
			digest := n.computeDigest(pendingReq)

			// Check if already in prepared requests
			alreadyPrepared := false
			for _, prepReq := range preparedReqs {
				if n.computeDigest(prepReq) == digest {
					alreadyPrepared = true
					break
				}
			}

			// Check if primary has already started processing this request
			if _, alreadyProcessing := n.processedReqs[digest]; alreadyProcessing {
				n.logger.Printf("New primary: Pending request %s->%s already being processed by primary (digest=%s...), skipping",
					pendingReq.Sender, pendingReq.Receiver, digest[:8])
				alreadyPrepared = true
			}

			if !alreadyPrepared {
				pendingReqs[digest] = pendingReq
				n.logger.Printf("New primary: Found pending unprepared request in view-change: %s->%s (digest=%s...)",
					pendingReq.Sender, pendingReq.Receiver, digest[:8])
			}
		}
	}

	// assign sequence numbers to pending requests
	maxSeq := n.seqNum
	for seqNum := range preparedReqs {
		if seqNum > maxSeq {
			maxSeq = seqNum
		}
	}

	// assign new sequence numbers to pending requests
	for digest, req := range pendingReqs {
		maxSeq++
		preparedReqs[maxSeq] = req
		n.logger.Printf("New primary: Assigning seq=%d to pending request %s->%s (digest=%s...)",
			maxSeq, req.Sender, req.Receiver, digest[:8])
	}

	// update sequence number
	n.seqNum = maxSeq

	// create new pre-prepares for all prepared requests
	for seqNum, req := range preparedReqs {
		pp := &pb.PrePrepare{
			View:      newView,
			SeqNum:    seqNum,
			Request:   req,
			Signature: n.sign(fmt.Sprintf("pp_%d_%d", newView, seqNum)),
		}
		prePrepares = append(prePrepares, pp)

		// create requestLog entry for this pre-prepare so that when backups send
		// prepare messages back, the primary can store them
		reqDigest := n.computeDigest(req)
		n.requestLog[seqNum] = &RequestLog{
			SeqNum:        seqNum,
			PrePrepare:    pp,
			Request:       req,
			View:          newView,
			Status:        StatusPrePrepared,
			PreparedProof: false,
			Prepares:      []*pb.Prepare{},
			Commits:       []*pb.Commit{},
		}
		n.processedReqs[reqDigest] = seqNum
		n.logger.Printf("New primary: Created requestLog entry for seq=%d (digest=%s...)", seqNum, reqDigest[:8])
	}

	// Create new-view message
	newViewMsg := &pb.NewView{
		NewView:     newView,
		ViewChanges: viewChanges,
		PrePrepares: prePrepares,
		Signature:   []byte(n.sign(fmt.Sprintf("nv_%d", newView))),
	}

	n.logger.Printf("New primary: Broadcasting new-view message for view %d with %d pre-prepares",
		newView, len(prePrepares))

	// Store in log
	n.newViewLog = append(n.newViewLog, newViewMsg)

	// Update own view
	n.view = newView

	// Don't clear processedReqs here - it may have already processed requests in this view
	// processedReqs will be cleared in SendNewView handler for backups
	// Primary should keep track of requests it has already started processing

	// Copy peers map before releasing lock
	peersCopy := make(map[int32]pb.PBFTServiceClient)
	for id, client := range n.peers {
		peersCopy[id] = client
	}

	// Release lock before making RPC calls
	n.mu.Unlock()

	// Broadcast new-view to all replicas asynchronously
	for peerID, client := range peersCopy {
		go func(id int32, c pb.PBFTServiceClient, msg *pb.NewView) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := c.SendNewView(ctx, msg)
			if err != nil {
				n.logger.Printf("Failed to send new-view to peer %d: %v", id, err)
			}
		}(peerID, client, newViewMsg)
	}
}

// SendNewView handles incoming new-view messages (RPC handler)
func (n *Node) SendNewView(ctx context.Context, nv *pb.NewView) (*pb.Empty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.logger.Printf("Received new-view: view=%d, with %d pre-prepares",
		nv.NewView, len(nv.PrePrepares))

	// Store new-view message
	n.newViewLog = append(n.newViewLog, nv)

	// Stop view-change timer when accepting new-view
	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
		n.viewChangeActive = false
		n.logger.Printf("Stopped view-change timer after accepting new-view for view %d", nv.NewView)
	}

	// Update view
	n.view = nv.NewView
	n.logger.Printf("Updated to view %d", n.view)

	// Clear processedReqs map to allow client retries after view change
	// The old primary may have failed, so requests need to be reprocessed
	n.processedReqs = make(map[string]int32)
	n.logger.Printf("Cleared processedReqs map for view %d (allowing client retries)", n.view)

	// Clear non-executed request log entries from OLD views that are not in new-view
	// Build set of sequence numbers in new-view pre-prepares
	newViewSeqs := make(map[int32]bool)
	for _, pp := range nv.PrePrepares {
		newViewSeqs[pp.SeqNum] = true
	}

	// Clear old entries not in new-view (except already executed ones)
	// IMPORTANT: Only clear entries from PREVIOUS views (view < nv.NewView)
	// Do NOT clear entries that are already in the NEW view (they may have just arrived)
	for seqNum, reqLog := range n.requestLog {
		if reqLog.Status != StatusExecuted && !newViewSeqs[seqNum] && reqLog.View < nv.NewView {
			delete(n.requestLog, seqNum)
			n.logger.Printf("Cleared old request log entry for seq=%d from previous view %d", seqNum, reqLog.View)
		}
	}

	// Process pre-prepares in new-view
	for _, pp := range nv.PrePrepares {
		// Check if already executed
		if reqLog, exists := n.requestLog[pp.SeqNum]; exists {
			if reqLog.Status == StatusExecuted {
				n.logger.Printf("Skipping already executed request seq=%d", pp.SeqNum)
				continue
			}
		}

		// Skip if Request is nil (should not happen, but defensive check)
		if pp.Request == nil {
			n.logger.Printf("WARNING: Skipping pre-prepare seq=%d in new-view with nil Request", pp.SeqNum)
			continue
		}

		// Add to request log and restart protocol
		reqLog := &RequestLog{
			SeqNum:     pp.SeqNum,
			View:       nv.NewView,
			Request:    pp.Request,
			Status:     StatusPrePrepared,
			PrePrepare: pp,
			Prepares:   make([]*pb.Prepare, 0),
			Commits:    make([]*pb.Commit, 0),
		}
		n.requestLog[pp.SeqNum] = reqLog

		// Send prepare for this request
		n.sendPrepare(pp)
	}

	// Process buffered pre-prepares that match the new view
	if len(n.bufferedPrePrepares) > 0 {
		n.logger.Printf("Processing %d buffered pre-prepares after view change to %d", len(n.bufferedPrePrepares), n.view)
		bufferedCount := 0
		for _, pp := range n.bufferedPrePrepares {
			if pp.View == n.view {
				bufferedCount++
				n.logger.Printf("Processing buffered pre-prepare: view=%d, seq=%d", pp.View, pp.SeqNum)

				// Process this buffered pre-prepare (similar to SendPrePrepare logic)
				// Check if we already have an entry for this sequence number
				var shouldSendCommit bool
				var shouldTryExecute bool
				var reqLog *RequestLog

				if existingLog, exists := n.requestLog[pp.SeqNum]; exists {
					existingLog.Request = pp.Request
					existingLog.PrePrepare = pp
					existingLog.View = pp.View

					wasCommitted := (existingLog.Status == StatusCommitted)

					if existingLog.Status != StatusCommitted && existingLog.Status != StatusExecuted {
						existingLog.Status = StatusPrePrepared
					}
					reqLog = existingLog

					if existingLog.PreparedProof {
						shouldSendCommit = true
						n.logger.Printf("Buffered pre-prepare filled placeholder for seq=%d, will send commit", pp.SeqNum)
					}

					if wasCommitted {
						shouldTryExecute = true
						n.logger.Printf("Buffered pre-prepare filled committed placeholder for seq=%d, will trigger execution", pp.SeqNum)
					}
				} else {
					// Create new entry
					reqLog = &RequestLog{
						SeqNum:     pp.SeqNum,
						View:       pp.View,
						Request:    pp.Request,
						Status:     StatusPrePrepared,
						PrePrepare: pp,
						Prepares:   make([]*pb.Prepare, 0),
						Commits:    make([]*pb.Commit, 0),
					}
					n.requestLog[pp.SeqNum] = reqLog
				}

				// Send prepare
				n.sendPrepare(pp)

				if shouldSendCommit && reqLog != nil {
					n.sendCommit(reqLog)
				}

				if shouldTryExecute && reqLog != nil {
					n.executeRequest(reqLog)
				}
			}
		}
		n.logger.Printf("Processed %d buffered pre-prepares for view %d", bufferedCount, n.view)

		// Clear all buffered pre-prepares (both old and processed ones)
		n.bufferedPrePrepares = make([]*pb.PrePrepare, 0)
	}

	return &pb.Empty{}, nil
}

// initiateViewChange starts view change protocol
func (n *Node) initiateViewChange() {
	n.mu.Lock()
	newView := n.view + 1
	n.logger.Printf("Initiating view change to view %d", newView)

	// Collect prepared requests
	prepared := make([]*pb.PreparedRequest, 0)
	for seqNum, reqLog := range n.requestLog {
		// Skip if not prepared, already executed, or Request is nil
		if reqLog.PreparedProof && reqLog.Status != StatusExecuted && reqLog.Request != nil {
			digest := n.computeDigest(reqLog.Request)
			prepared = append(prepared, &pb.PreparedRequest{
				SeqNum:        seqNum,
				RequestDigest: digest,
				View:          reqLog.View,
			})
		}
	}

	// Collect pending unprepared requests
	pending := make([]*pb.ClientRequest, 0)
	for digest, req := range n.pendingReqStore {
		alreadyPrepared := false
		for seqNum, reqLog := range n.requestLog {
			if reqLog.Request != nil && n.computeDigest(reqLog.Request) == digest {
				alreadyPrepared = true
				n.logger.Printf("Request digest %s... already in log at seq=%d, not adding to pending", digest[:8], seqNum)
				break
			}
		}
		if !alreadyPrepared {
			pending = append(pending, req)
			n.logger.Printf("Adding pending unprepared request to view-change: %s->%s (digest=%s...)",
				req.Sender, req.Receiver, digest[:8])
		}
	}

	// Create view-change message
	viewChange := &pb.ViewChange{
		NewView:   newView,
		ReplicaId: n.id,
		Prepared:  prepared,
		Pending:   pending, // Include pending unprepared requests
		Signature: []byte(n.sign(fmt.Sprintf("vc_%d", newView))),
	}

	n.logger.Printf("Sending view-change to all replicas for view %d with %d prepared requests and %d pending requests",
		newView, len(prepared), len(pending))

	// Store own view-change
	if _, exists := n.viewChangeLog[newView]; !exists {
		n.viewChangeLog[newView] = make(map[int32]*pb.ViewChange)
	}
	n.viewChangeLog[newView][n.id] = viewChange

	// Update view
	n.view = newView

	// Check if this node is the new primary and has collected 2f+1 view-changes
	newPrimary := newView % numNodes
	if n.id == newPrimary {
		count := len(n.viewChangeLog[newView])
		if count >= 2*f+1 {
			n.logger.Printf("Primary for view %d: Have %d view-changes, triggering new-view", newView, count)
			// Release lock before calling handleNewViewAsPrimary
			n.mu.Unlock()
			go n.handleNewViewAsPrimary(newView)
			return // Early return after triggering new-view
		}
	}

	peersCopy := make(map[int32]pb.PBFTServiceClient)
	for id, client := range n.peers {
		peersCopy[id] = client
	}

	n.logger.Printf("Copied %d peers for view-change broadcast", len(peersCopy))

	n.mu.Unlock()

	n.logger.Printf("Starting to broadcast view-change to %d peers", len(peersCopy))

	// broadcast view-change to all replicas in async way
	for peerID, client := range peersCopy {
		go func(id int32, c pb.PBFTServiceClient, vc *pb.ViewChange) {
			n.logger.Printf("Attempting to send view-change to peer %d for view %d", id, vc.NewView)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := c.SendViewChange(ctx, vc)
			if err != nil {
				n.logger.Printf("Failed to send view-change to peer %d: %v", id, err)
			} else {
				n.logger.Printf("Successfully sent view-change to peer %d", id)
			}
		}(peerID, client, viewChange)
	}
}

// startRequestTimer starts a timer for a specific request sequence number
func (n *Node) startRequestTimer(seqNum int32) {
	// Cancel existing timer if any
	if timer, exists := n.requestTimers[seqNum]; exists {
		timer.Stop()
		delete(n.requestTimers, seqNum)
	}

	// create a new timer that triggers view change on expiration
	n.requestTimers[seqNum] = time.AfterFunc(n.timerTimeout, func() {
		n.handleRequestTimeout(seqNum)
	})

	n.logger.Printf("Started timer for seq=%d (timeout: %v)", seqNum, n.timerTimeout)
}

// stopRequestTimer stops the timer for a specific request
func (n *Node) stopRequestTimer(seqNum int32) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if timer, exists := n.requestTimers[seqNum]; exists {
		timer.Stop()
		delete(n.requestTimers, seqNum)
		n.logger.Printf("Stopped timer for seq=%d", seqNum)
	}
}

// handleRequestTimeout is called when a request timer expires
func (n *Node) handleRequestTimeout(seqNum int32) {
	n.mu.Lock()

	reqLog, exists := n.requestLog[seqNum]
	if !exists || reqLog.Status == StatusExecuted {
		n.mu.Unlock()
		return // Already executed, no need for view change
	}

	if n.isByzantine && n.attackType == "crash" {
		n.logger.Printf("TIMEOUT: Byzantine crash node seq=%d not executed, but not initiating view change (crash attack)", seqNum)
		n.mu.Unlock()
		return
	}

	n.logger.Printf("TIMEOUT: Request seq=%d not executed (status=%s), initiating view change", seqNum, reqLog.Status)
	n.mu.Unlock()

	n.initiateViewChange()
}

// handlePendingRequestTimeout handles timeout for client requests waiting for pre-prepare from primary
func (n *Node) handlePendingRequestTimeout(reqDigest string) {
	n.mu.Lock()

	// Remove the timer from pendingRequests
	if timer, exists := n.pendingRequests[reqDigest]; exists {
		timer.Stop()
		delete(n.pendingRequests, reqDigest)
	}

	for _, reqLog := range n.requestLog {
		if reqLog.Request != nil && n.computeDigest(reqLog.Request) == reqDigest {
			if reqLog.Status != StatusNone {
				n.logger.Printf("Pending request timeout fired but pre-prepare already received (seq=%d), ignoring", reqLog.SeqNum)
				n.mu.Unlock()
				return
			}
		}
	}

	// Byzantine crash nodes: Only initiate view change once
	if n.isByzantine && n.attackType == "crash" {
		newView := n.view + 1
		if vcMap, exists := n.viewChangeLog[newView]; exists {
			if _, sent := vcMap[n.id]; sent {
				n.logger.Printf("TIMEOUT: Byzantine crash node already sent view-change for view %d, not sending another", newView)
				n.mu.Unlock()
				return
			}
		}
	}

	n.logger.Printf("TIMEOUT: Pending request (digest=%s...) not received pre-prepare from primary, initiating view change", reqDigest[:8])
	n.mu.Unlock()

	n.initiateViewChange()
}

// startViewChangeTimer starts timer to wait for new-view message after sending view-change
func (n *Node) startViewChangeTimer(timeout time.Duration) {
	if n.viewChangeActive {
		return
	}
	n.viewChangeActive = true
	currentView := n.view

	n.viewChangeTimer = time.AfterFunc(timeout, func() {
		n.logger.Printf("View change timer expired for view %d, initiating next view change", currentView)
		n.initiateViewChange()
	})
}

// stopViewChangeTimer stops the view change timer
func (n *Node) stopViewChangeTimer() {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
	}
	n.viewChangeActive = false
}

// RPC Handlers for debug/inspection functions

// PrintLog RPC handler
func (n *Node) PrintLog(ctx context.Context, req *pb.NodeRequest) (*pb.LogResponse, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	entries := make([]*pb.LogEntry, 0)

	// Find the maximum sequence number in the requestLog
	maxSeq := int32(0)
	for seqNum := range n.requestLog {
		if seqNum > maxSeq {
			maxSeq = seqNum
		}
	}

	// Add regular requests with sequence numbers (iterate through all entries)
	for seqNum := int32(1); seqNum <= maxSeq; seqNum++ {
		if reqLog, exists := n.requestLog[seqNum]; exists {
			// Skip placeholder entries with nil Request
			if reqLog.Request == nil {
				continue
			}
			entry := &pb.LogEntry{
				SeqNum:          reqLog.SeqNum,
				View:            reqLog.View,
				Status:          string(reqLog.Status),
				RequestType:     reqLog.Request.RequestType.String(),
				Sender:          reqLog.Request.Sender,
				Receiver:        reqLog.Request.Receiver,
				Amount:          reqLog.Request.Amount,
				ExecutionResult: reqLog.ExecutionResult,
			}
			entries = append(entries, entry)
		}
	}

	// Add read-only requests (no sequence number)
	for _, readOnlyReq := range n.readOnlyLog {
		entry := &pb.LogEntry{
			SeqNum:          0, // No sequence number for read-only
			View:            n.view,
			Status:          "E",
			RequestType:     readOnlyReq.RequestType.String(),
			Sender:          readOnlyReq.Sender,
			Receiver:        "",
			Amount:          0,
			ExecutionResult: "success",
		}
		entries = append(entries, entry)
	}

	return &pb.LogResponse{
		NodeId:  n.id,
		Entries: entries,
	}, nil
}

// PrintDB RPC handler
func (n *Node) PrintDB(ctx context.Context, req *pb.NodeRequest) (*pb.DBResponse, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	entries := make([]*pb.DBEntry, 0)
	for _, client := range []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"} {
		entry := &pb.DBEntry{
			ClientId: client,
			Balance:  n.db[client],
		}
		entries = append(entries, entry)
	}

	return &pb.DBResponse{
		NodeId:  n.id,
		Entries: entries,
	}, nil
}

// PrintStatus RPC handler
func (n *Node) PrintStatus(ctx context.Context, req *pb.StatusRequest) (*pb.StatusResponse, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	status := string(StatusNone)
	if reqLog, exists := n.requestLog[req.SeqNum]; exists {
		status = string(reqLog.Status)
	}

	nodeStatus := &pb.NodeStatus{
		NodeId: n.id,
		Status: status,
	}

	return &pb.StatusResponse{
		SeqNum:       req.SeqNum,
		NodeStatuses: []*pb.NodeStatus{nodeStatus},
	}, nil
}

// PrintView RPC handler
func (n *Node) PrintView(ctx context.Context, req *pb.NodeRequest) (*pb.ViewResponse, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	return &pb.ViewResponse{
		NodeId:   n.id,
		NewViews: n.newViewLog,
	}, nil
}

// ResetState clears all state for next test set
func (n *Node) ResetState() {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.logger.Printf("Resetting node state for new test set")

	// Reset view to 1
	n.view = 1
	n.seqNum = 0

	// Reset balances
	for _, client := range []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"} {
		n.db[client] = 10
	}

	// Clear logs
	n.requestLog = make(map[int32]*RequestLog)
	n.readOnlyLog = make([]*pb.ClientRequest, 0)
	n.viewChangeLog = make(map[int32]map[int32]*pb.ViewChange)
	n.newViewLog = make([]*pb.NewView, 0)

	// Clear processed requests map (for deduplication)
	n.processedReqs = make(map[string]int32)

	// Clear pending requests
	n.pendingRequests = make(map[string]*time.Timer)
	n.pendingReqStore = make(map[string]*pb.ClientRequest)

	// Clear buffered pre-prepares
	n.bufferedPrePrepares = make([]*pb.PrePrepare, 0)

	// Reset Byzantine behavior
	n.isByzantine = false
	n.attackType = ""
	n.darkTargets = make(map[int32]bool)
	n.equivocTargets = make(map[int32]bool)

	// Stop all request timers
	for _, timer := range n.requestTimers {
		timer.Stop()
	}
	n.requestTimers = make(map[int32]*time.Timer)

	// Stop all pending request timers
	for _, timer := range n.pendingRequests {
		timer.Stop()
	}
	n.pendingRequests = make(map[string]*time.Timer)

	// Stop view change timer
	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
	}
	n.viewChangeActive = false

	n.logger.Printf("Node state reset complete")
}

// SetByzantine configures Byzantine behavior
func (n *Node) SetByzantine(attackType string, targets map[int32]bool, equivocTargets map[int32]bool) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.isByzantine = true
	n.attackType = attackType
	n.darkTargets = targets
	n.equivocTargets = equivocTargets

	n.logger.Printf("Byzantine behavior configured: attack=%s, dark_targets=%v, equivoc_targets=%v",
		attackType, targets, equivocTargets)
}

// ResetNode RPC handler
func (n *Node) ResetNode(ctx context.Context, req *pb.NodeRequest) (*pb.Empty, error) {
	n.ResetState()
	return &pb.Empty{}, nil
}

// SetByzantineNode RPC handler
func (n *Node) SetByzantineNode(ctx context.Context, req *pb.ByzantineConfig) (*pb.Empty, error) {
	darkTargets := make(map[int32]bool)
	for _, target := range req.DarkTargets {
		darkTargets[target] = true
	}

	equivocTargets := make(map[int32]bool)
	for _, target := range req.EquivocTargets {
		equivocTargets[target] = true
	}

	n.SetByzantine(req.AttackType, darkTargets, equivocTargets)

	return &pb.Empty{}, nil
}

// SetNodeLiveness RPC handler
func (n *Node) SetNodeLiveness(ctx context.Context, req *pb.LivenessConfig) (*pb.Empty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.isLive = req.IsLive
	n.logger.Printf("Node liveness set to: %v", n.isLive)

	return &pb.Empty{}, nil
}

func main() {
	// Parse command-line arguments
	nodeID := flag.Int("id", 1, "Node ID (1-7)")
	flag.Parse()

	if *nodeID < 1 || *nodeID > numNodes {
		log.Fatalf("Invalid node ID: %d (must be 1-%d)", *nodeID, numNodes)
	}

	// Create node
	node := NewNode(int32(*nodeID))
	node.setupLogger()
	defer node.logFile.Close()

	// Start gRPC server
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", basePort+*nodeID))
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	grpcServer := grpc.NewServer()
	pb.RegisterPBFTServiceServer(grpcServer, node)

	node.logger.Printf("Node %d starting on port %d", *nodeID, basePort+*nodeID)

	// Connect to peers in background
	go func() {
		time.Sleep(2 * time.Second) // Wait for other nodes to start
		node.connectToPeers()
	}()

	// Start server
	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("Failed to serve: %v", err)
	}
}
