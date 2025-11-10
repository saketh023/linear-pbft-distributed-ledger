// SmallBank Benchmark - Standalone workload generator for PBFT
// Maps 5 SmallBank operations to PBFT transfers using A_CHK/A_SAV account naming

package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	pb "pbft-module/proto"
)

// BenchmarkConfig defines SmallBank benchmark parameters
type BenchmarkConfig struct {
	NumTransactions    int
	ConcurrencyLevel   int
	TransactionMix     TransactionMix
	AccessSkew         string // "uniform" or "zipfian"
	WarmupTransactions int
	ReportInterval     int
	ZipfianS           float64 // Zipfian skew parameter (default 0.9)
	TimeoutSeconds     int     // Timeout per transaction (default 7)
}

// TransactionMix defines operation percentage distribution (must sum to 1.0)
type TransactionMix struct {
	TransactSavings float64
	DepositChecking float64
	Amalgamate      float64
	WriteCheck      float64
	SendPayment     float64
}

// DefaultMix returns standard SmallBank mix (25/15/15/25/20)
func DefaultMix() TransactionMix {
	return TransactionMix{
		TransactSavings: 0.25,
		DepositChecking: 0.15,
		Amalgamate:      0.15,
		WriteCheck:      0.25,
		SendPayment:     0.20,
	}
}

type TransactionType int

const (
	TxnTransactSavings TransactionType = iota
	TxnDepositChecking
	TxnAmalgamate
	TxnWriteCheck
	TxnSendPayment
)

func (t TransactionType) String() string {
	switch t {
	case TxnTransactSavings:
		return "TransactSavings"
	case TxnDepositChecking:
		return "DepositChecking"
	case TxnAmalgamate:
		return "Amalgamate"
	case TxnWriteCheck:
		return "WriteCheck"
	case TxnSendPayment:
		return "SendPayment"
	default:
		return "Unknown"
	}
}

type SmallBankTransaction struct {
	Type      TransactionType
	Customer1 string
	Customer2 string
	Amount    int32
	Timestamp int64
	ClientID  string
}

type TransactionResult struct {
	Type      TransactionType
	Success   bool
	Latency   time.Duration
	Timestamp time.Time
	ErrorMsg  string
}

type BenchmarkMetrics struct {
	mu             sync.Mutex
	startTime      time.Time
	endTime        time.Time
	results        []TransactionResult
	successCount   int64
	failureCount   int64
	totalLatency   int64
	perTypeSuccess map[TransactionType]int64
	perTypeFailure map[TransactionType]int64
	perTypeLatency map[TransactionType]int64
	perTypeCount   map[TransactionType]int64
}

func NewBenchmarkMetrics() *BenchmarkMetrics {
	return &BenchmarkMetrics{
		results:        make([]TransactionResult, 0),
		perTypeSuccess: make(map[TransactionType]int64),
		perTypeFailure: make(map[TransactionType]int64),
		perTypeLatency: make(map[TransactionType]int64),
		perTypeCount:   make(map[TransactionType]int64),
	}
}

func (m *BenchmarkMetrics) RecordResult(result TransactionResult) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.results = append(m.results, result)

	if result.Success {
		atomic.AddInt64(&m.successCount, 1)
		m.perTypeSuccess[result.Type]++
	} else {
		atomic.AddInt64(&m.failureCount, 1)
		m.perTypeFailure[result.Type]++
	}

	latencyNs := result.Latency.Nanoseconds()
	atomic.AddInt64(&m.totalLatency, latencyNs)
	m.perTypeLatency[result.Type] += latencyNs
	m.perTypeCount[result.Type]++
}

const (
	accountTypeSavings  = "SAV"
	accountTypeChecking = "CHK"
)

var clientIDs = []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}

func getSavingsAccount(clientID string) string {
	return fmt.Sprintf("%s_%s", clientID, accountTypeSavings)
}

func getCheckingAccount(clientID string) string {
	return fmt.Sprintf("%s_%s", clientID, accountTypeChecking)
}

type WorkloadGenerator struct {
	config     BenchmarkConfig
	rng        *rand.Rand
	cumulative []float64
	zipfRanks  []float64
}

func NewWorkloadGenerator(config BenchmarkConfig) *WorkloadGenerator {
	wg := &WorkloadGenerator{
		config:     config,
		rng:        rand.New(rand.NewSource(time.Now().UnixNano())),
		cumulative: make([]float64, 5),
	}

	mix := config.TransactionMix
	wg.cumulative[0] = mix.TransactSavings
	wg.cumulative[1] = wg.cumulative[0] + mix.DepositChecking
	wg.cumulative[2] = wg.cumulative[1] + mix.Amalgamate
	wg.cumulative[3] = wg.cumulative[2] + mix.WriteCheck
	wg.cumulative[4] = wg.cumulative[3] + mix.SendPayment

	if config.AccessSkew == "zipfian" {
		wg.zipfRanks = computeZipfianRanks(len(clientIDs), config.ZipfianS)
	}

	return wg
}

func (wg *WorkloadGenerator) selectTransactionType() TransactionType {
	r := wg.rng.Float64()
	for i, cum := range wg.cumulative {
		if r <= cum {
			return TransactionType(i)
		}
	}
	return TxnSendPayment
}

func (wg *WorkloadGenerator) selectAccount() string {
	if wg.config.AccessSkew == "zipfian" {
		return wg.selectZipfianAccount()
	}
	return clientIDs[wg.rng.Intn(len(clientIDs))]
}

func (wg *WorkloadGenerator) selectZipfianAccount() string {
	r := wg.rng.Float64()
	cumSum := 0.0
	for i, prob := range wg.zipfRanks {
		cumSum += prob
		if r <= cumSum {
			return clientIDs[i]
		}
	}
	return clientIDs[len(clientIDs)-1]
}

func (wg *WorkloadGenerator) selectTwoAccounts() (string, string) {
	acc1 := wg.selectAccount()
	acc2 := wg.selectAccount()
	for acc2 == acc1 {
		acc2 = wg.selectAccount()
	}
	return acc1, acc2
}

func (wg *WorkloadGenerator) generateAmount() int32 {
	return int32(wg.rng.Intn(100) + 1)
}

func (wg *WorkloadGenerator) GenerateTransaction() SmallBankTransaction {
	txnType := wg.selectTransactionType()
	clientID := wg.selectAccount()

	txn := SmallBankTransaction{
		Type:      txnType,
		Timestamp: time.Now().UnixNano(),
		ClientID:  clientID,
	}

	switch txnType {
	case TxnTransactSavings:
		txn.Customer1 = clientID
		txn.Amount = wg.generateAmount()
		if wg.rng.Float64() < 0.5 {
			txn.Amount = -txn.Amount
		}

	case TxnDepositChecking:
		txn.Customer1 = clientID
		txn.Amount = wg.generateAmount()

	case TxnAmalgamate:
		cust1, cust2 := wg.selectTwoAccounts()
		txn.Customer1 = cust1
		txn.Customer2 = cust2
		txn.Amount = 0

	case TxnWriteCheck:
		txn.Customer1 = clientID
		txn.Amount = wg.generateAmount()

	case TxnSendPayment:
		cust1, cust2 := wg.selectTwoAccounts()
		txn.Customer1 = cust1
		txn.Customer2 = cust2
		txn.Amount = wg.generateAmount()
	}

	return txn
}

type SmallBankExecutor struct {
	nodeClients map[int32]pb.PBFTServiceClient
	logger      *log.Logger
	currentView int32
	timeout     time.Duration
}

func NewSmallBankExecutor(nodeClients map[int32]pb.PBFTServiceClient, logger *log.Logger, timeoutSeconds int) *SmallBankExecutor {
	return &SmallBankExecutor{
		nodeClients: nodeClients,
		logger:      logger,
		currentView: 1,
		timeout:     time.Duration(timeoutSeconds) * time.Second,
	}
}

func (e *SmallBankExecutor) ExecuteTransaction(txn SmallBankTransaction) TransactionResult {
	startTime := time.Now()
	result := TransactionResult{
		Type:      txn.Type,
		Timestamp: startTime,
	}

	var success bool
	var err error

	switch txn.Type {
	case TxnTransactSavings:
		success, err = e.executeTransactSavings(txn)
	case TxnDepositChecking:
		success, err = e.executeDepositChecking(txn)
	case TxnAmalgamate:
		success, err = e.executeAmalgamate(txn)
	case TxnWriteCheck:
		success, err = e.executeWriteCheck(txn)
	case TxnSendPayment:
		success, err = e.executeSendPayment(txn)
	}

	result.Success = success
	result.Latency = time.Since(startTime)
	if err != nil {
		result.ErrorMsg = err.Error()
	}

	return result
}

func (e *SmallBankExecutor) executeTransactSavings(txn SmallBankTransaction) (bool, error) {
	savingsAcct := getSavingsAccount(txn.Customer1)

	var sender, receiver string
	var amount int32

	if txn.Amount > 0 {
		sender = "SYSTEM"
		receiver = savingsAcct
		amount = txn.Amount
	} else {
		sender = savingsAcct
		receiver = "SYSTEM"
		amount = -txn.Amount
	}

	return e.sendTransferRequest(txn.ClientID, sender, receiver, amount)
}

func (e *SmallBankExecutor) executeDepositChecking(txn SmallBankTransaction) (bool, error) {
	checkingAcct := getCheckingAccount(txn.Customer1)
	return e.sendTransferRequest(txn.ClientID, "SYSTEM", checkingAcct, txn.Amount)
}

func (e *SmallBankExecutor) executeAmalgamate(txn SmallBankTransaction) (bool, error) {
	checkingAcct := getCheckingAccount(txn.Customer1)
	balance, err := e.getBalance(checkingAcct)
	if err != nil || balance <= 0 {
		return false, fmt.Errorf("insufficient balance in %s", checkingAcct)
	}

	savingsAcct := getSavingsAccount(txn.Customer2)
	return e.sendTransferRequest(txn.ClientID, checkingAcct, savingsAcct, balance)
}

func (e *SmallBankExecutor) executeWriteCheck(txn SmallBankTransaction) (bool, error) {
	checkingAcct := getCheckingAccount(txn.Customer1)
	return e.sendTransferRequest(txn.ClientID, checkingAcct, "SYSTEM", txn.Amount)
}

func (e *SmallBankExecutor) executeSendPayment(txn SmallBankTransaction) (bool, error) {
	checkingAcct1 := getCheckingAccount(txn.Customer1)
	checkingAcct2 := getCheckingAccount(txn.Customer2)
	return e.sendTransferRequest(txn.ClientID, checkingAcct1, checkingAcct2, txn.Amount)
}

func (e *SmallBankExecutor) sendTransferRequest(clientID, sender, receiver string, amount int32) (bool, error) {
	req := &pb.ClientRequest{
		ClientId:    clientID,
		Sender:      sender,
		Receiver:    receiver,
		Amount:      amount,
		RequestType: pb.RequestType_TRANSFER,
		Timestamp:   time.Now().UnixNano(),
		Signature:   e.sign(clientID, sender, receiver, amount),
	}

	leaderID := e.currentView % 7
	if leaderID == 0 {
		leaderID = 7
	}

	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()

	if nodeClient, ok := e.nodeClients[leaderID]; ok {
		reply, err := nodeClient.SendClientRequest(ctx, req)
		if err != nil {
			e.logger.Printf("Error sending request to node %d: %v", leaderID, err)
			return false, err
		}

		if reply.View > e.currentView {
			e.currentView = reply.View
		}

		return reply.Success, nil
	}

	return false, fmt.Errorf("node %d not available", leaderID)
}

func (e *SmallBankExecutor) getBalance(accountID string) (int32, error) {
	req := &pb.ClientRequest{
		ClientId:    accountID,
		Sender:      accountID,
		Receiver:    "",
		Amount:      0,
		RequestType: pb.RequestType_BALANCE,
		Timestamp:   time.Now().UnixNano(),
		Signature:   e.sign(accountID, accountID, "", 0),
	}

	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()

	balanceCounts := make(map[int32]int)

	for _, nodeClient := range e.nodeClients {
		reply, err := nodeClient.SendClientRequest(ctx, req)
		if err == nil && reply.Success {
			balanceCounts[reply.Balance]++
		}
	}

	for balance, count := range balanceCounts {
		if count >= 5 {
			return balance, nil
		}
	}

	return 0, fmt.Errorf("insufficient matching balance replies")
}

func (e *SmallBankExecutor) sign(clientID, sender, receiver string, amount int32) string {
	data := fmt.Sprintf("%s_%s_%s_%d_%d", clientID, sender, receiver, amount, time.Now().UnixNano())
	minLen := 8
	if len(data) < minLen {
		minLen = len(data)
	}
	return fmt.Sprintf("SIG_%s_%s", clientID, data[:minLen])
}

func RunSmallBankBenchmark(nodeClients map[int32]pb.PBFTServiceClient, config BenchmarkConfig) {
	logFile, logger := setupBenchmarkLogger()
	defer logFile.Close()

	logger.Println("=== SmallBank Benchmark Started ===")
	logger.Printf("Configuration: %+v", config)

	fmt.Println("\n========================================")
	fmt.Println("SmallBank Benchmark Starting")
	fmt.Println("========================================")
	fmt.Printf("Total Transactions: %d\n", config.NumTransactions)
	fmt.Printf("Concurrency Level: %d\n", config.ConcurrencyLevel)
	fmt.Printf("Access Skew: %s\n", config.AccessSkew)
	fmt.Printf("Transaction Mix:\n")
	fmt.Printf("  TransactSavings: %.1f%%\n", config.TransactionMix.TransactSavings*100)
	fmt.Printf("  DepositChecking: %.1f%%\n", config.TransactionMix.DepositChecking*100)
	fmt.Printf("  Amalgamate: %.1f%%\n", config.TransactionMix.Amalgamate*100)
	fmt.Printf("  WriteCheck: %.1f%%\n", config.TransactionMix.WriteCheck*100)
	fmt.Printf("  SendPayment: %.1f%%\n", config.TransactionMix.SendPayment*100)
	fmt.Println("========================================\n")

	generator := NewWorkloadGenerator(config)
	executor := NewSmallBankExecutor(nodeClients, logger, config.TimeoutSeconds)
	metrics := NewBenchmarkMetrics()

	initializeAccounts(executor, logger)

	if config.WarmupTransactions > 0 {
		fmt.Printf("Running warmup phase (%d transactions)...\n", config.WarmupTransactions)
		runWarmup(generator, executor, config.WarmupTransactions, logger)
		fmt.Println("Warmup complete\n")
	}

	metrics.startTime = time.Now()

	workloadQueue := make(chan SmallBankTransaction, config.NumTransactions)
	for i := 0; i < config.NumTransactions; i++ {
		workloadQueue <- generator.GenerateTransaction()
	}
	close(workloadQueue)

	var completedCount int64
	progressTicker := time.NewTicker(2 * time.Second)
	defer progressTicker.Stop()

	go func() {
		for range progressTicker.C {
			completed := atomic.LoadInt64(&completedCount)
			progress := float64(completed) / float64(config.NumTransactions) * 100
			fmt.Printf("Progress: %d/%d (%.1f%%) transactions completed\n",
				completed, config.NumTransactions, progress)
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < config.ConcurrencyLevel; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for txn := range workloadQueue {
				result := executor.ExecuteTransaction(txn)
				metrics.RecordResult(result)
				atomic.AddInt64(&completedCount, 1)

				logger.Printf("[Worker-%d] %s: success=%v, latency=%v",
					workerID, txn.Type.String(), result.Success, result.Latency)
			}
		}(i)
	}

	wg.Wait()
	metrics.endTime = time.Now()
	progressTicker.Stop()

	fmt.Println("\n========================================")
	fmt.Println("Benchmark Complete - Generating Report")
	fmt.Println("========================================\n")

	report := generateReport(metrics, config)
	fmt.Println(report)

	reportFile := "smallbank_results.txt"
	err := os.WriteFile(reportFile, []byte(report), 0644)
	if err != nil {
		logger.Printf("Error writing report file: %v", err)
	} else {
		fmt.Printf("\nResults saved to: %s\n", reportFile)
		logger.Printf("Results saved to: %s", reportFile)
	}

	logger.Println("=== SmallBank Benchmark Completed ===")
}

func setupBenchmarkLogger() (*os.File, *log.Logger) {
	logFileName := "smallbank_benchmark.log"
	os.Remove(logFileName)

	logFile, err := os.OpenFile(logFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		panic(fmt.Sprintf("Failed to open benchmark log file: %v", err))
	}

	logger := log.New(logFile, "[SmallBank] ", log.LstdFlags)
	return logFile, logger
}

func initializeAccounts(executor *SmallBankExecutor, logger *log.Logger) {
	logger.Println("Initializing SmallBank accounts...")
	fmt.Println("Initializing accounts (10 units each for checking and savings)...")

	for _, clientID := range clientIDs {
		checkingAcct := getCheckingAccount(clientID)
		savingsAcct := getSavingsAccount(clientID)
		logger.Printf("Initialized accounts: %s, %s", checkingAcct, savingsAcct)
	}

	logger.Println("Account initialization complete")
	fmt.Println("Account initialization complete\n")
}

func runWarmup(generator *WorkloadGenerator, executor *SmallBankExecutor, count int, logger *log.Logger) {
	for i := 0; i < count; i++ {
		txn := generator.GenerateTransaction()
		executor.ExecuteTransaction(txn)
	}
}

func generateReport(metrics *BenchmarkMetrics, config BenchmarkConfig) string {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()

	duration := metrics.endTime.Sub(metrics.startTime)
	throughput := float64(len(metrics.results)) / duration.Seconds()

	latencies := make([]time.Duration, len(metrics.results))
	for i, r := range metrics.results {
		latencies[i] = r.Latency
	}
	sort.Slice(latencies, func(i, j int) bool {
		return latencies[i] < latencies[j]
	})

	var avgLatency time.Duration
	if len(latencies) > 0 {
		avgLatency = time.Duration(metrics.totalLatency / int64(len(latencies)))
	}

	median := latencies[len(latencies)/2]
	p95 := latencies[int(float64(len(latencies))*0.95)]
	p99 := latencies[int(float64(len(latencies))*0.99)]

	report := fmt.Sprintf("\n=== SmallBank Benchmark Results ===\n")
	report += fmt.Sprintf("Execution Time: %v\n", duration)
	report += fmt.Sprintf("Total Transactions: %d\n", len(metrics.results))
	report += fmt.Sprintf("Successful: %d\n", metrics.successCount)
	report += fmt.Sprintf("Failed: %d\n", metrics.failureCount)
	report += fmt.Sprintf("Success Rate: %.2f%%\n", float64(metrics.successCount)/float64(len(metrics.results))*100)
	report += fmt.Sprintf("\nThroughput: %.2f txn/sec\n", throughput)

	report += fmt.Sprintf("\nLatency Statistics:\n")
	report += fmt.Sprintf("  Average: %v\n", avgLatency)
	report += fmt.Sprintf("  Median: %v\n", median)
	report += fmt.Sprintf("  P95: %v\n", p95)
	report += fmt.Sprintf("  P99: %v\n", p99)
	report += fmt.Sprintf("  Min: %v\n", latencies[0])
	report += fmt.Sprintf("  Max: %v\n", latencies[len(latencies)-1])

	report += fmt.Sprintf("\nPer-Operation Breakdown:\n")
	for txnType := TxnTransactSavings; txnType <= TxnSendPayment; txnType++ {
		count := metrics.perTypeCount[txnType]
		if count == 0 {
			continue
		}
		success := metrics.perTypeSuccess[txnType]
		failure := metrics.perTypeFailure[txnType]
		avgLat := time.Duration(metrics.perTypeLatency[txnType] / count)
		successRate := float64(success) / float64(count) * 100

		report += fmt.Sprintf("  %s:\n", txnType.String())
		report += fmt.Sprintf("    Total: %d txn\n", count)
		report += fmt.Sprintf("    Success: %d (%.1f%%)\n", success, successRate)
		report += fmt.Sprintf("    Failed: %d\n", failure)
		report += fmt.Sprintf("    Avg Latency: %v\n", avgLat)
	}

	report += fmt.Sprintf("\nConfiguration:\n")
	report += fmt.Sprintf("  Concurrency Level: %d\n", config.ConcurrencyLevel)
	report += fmt.Sprintf("  Access Skew: %s\n", config.AccessSkew)
	report += fmt.Sprintf("  Transaction Mix:\n")
	report += fmt.Sprintf("    TransactSavings: %.1f%%\n", config.TransactionMix.TransactSavings*100)
	report += fmt.Sprintf("    DepositChecking: %.1f%%\n", config.TransactionMix.DepositChecking*100)
	report += fmt.Sprintf("    Amalgamate: %.1f%%\n", config.TransactionMix.Amalgamate*100)
	report += fmt.Sprintf("    WriteCheck: %.1f%%\n", config.TransactionMix.WriteCheck*100)
	report += fmt.Sprintf("    SendPayment: %.1f%%\n", config.TransactionMix.SendPayment*100)

	report += fmt.Sprintf("\n===================================\n")

	return report
}

func computeZipfianRanks(n int, s float64) []float64 {
	ranks := make([]float64, n)
	sum := 0.0

	for i := 0; i < n; i++ {
		rank := 1.0 / math.Pow(float64(i+1), s)
		ranks[i] = rank
		sum += rank
	}

	for i := 0; i < n; i++ {
		ranks[i] /= sum
	}

	return ranks
}
