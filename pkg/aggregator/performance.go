package aggregator

import (
	"sync"
	"time"

	"github.com/ebpf-observability/framework/pkg/events"
)

// PerformanceAggregator aggregates performance metrics
type PerformanceAggregator struct {
	mu sync.RWMutex

	// Function metrics
	functionMetrics map[string]*FunctionMetrics

	// Memory metrics
	memoryMetrics map[uint32]*ProcessMemoryMetrics

	// Event counters
	eventCounters map[int]int64
}

// FunctionMetrics tracks metrics for a specific function
type FunctionMetrics struct {
	Name         string        `json:"name"`
	CallCount    uint64        `json:"call_count"`
	TotalTime    time.Duration `json:"total_time"`
	MinTime      time.Duration `json:"min_time"`
	MaxTime      time.Duration `json:"max_time"`
	AvgTime      time.Duration `json:"avg_time"`
	LastCalled   time.Time     `json:"last_called"`
}

// ProcessMemoryMetrics tracks memory metrics for a process
type ProcessMemoryMetrics struct {
	PID            uint32    `json:"pid"`
	AllocatedTotal uint64    `json:"allocated_total"`
	FreedTotal     uint64    `json:"freed_total"`
	CurrentUsage   uint64    `json:"current_usage"`
	LastUpdate     time.Time `json:"last_update"`
}

// PerformanceReport represents a performance report
type PerformanceReport struct {
	Timestamp         time.Time                      `json:"timestamp"`
	Duration          time.Duration                  `json:"duration"`
	FunctionMetrics   map[string]*FunctionMetrics    `json:"function_metrics"`
	MemoryMetrics     map[uint32]*ProcessMemoryMetrics `json:"memory_metrics"`
	EventCounters     map[int]int64                  `json:"event_counters"`
	Summary           ReportSummary                  `json:"summary"`
}

// ReportSummary provides a summary of the performance report
type ReportSummary struct {
	TotalEvents       int64         `json:"total_events"`
	TotalFunctionCalls uint64       `json:"total_function_calls"`
	TotalMemoryAlloc  uint64        `json:"total_memory_alloc"`
	AvgFunctionTime   time.Duration `json:"avg_function_time"`
	TopFunctions      []string      `json:"top_functions"`
}

// NewPerformanceAggregator creates a new performance aggregator
func NewPerformanceAggregator() *PerformanceAggregator {
	return &PerformanceAggregator{
		functionMetrics: make(map[string]*FunctionMetrics),
		memoryMetrics:   make(map[uint32]*ProcessMemoryMetrics),
		eventCounters:   make(map[int]int64),
	}
}

// ProcessEvent processes an event and updates metrics
func (pa *PerformanceAggregator) ProcessEvent(data []byte) error {
	event, err := events.ParseEvent(data)
	if err != nil {
		return err
	}

	pa.mu.Lock()
	defer pa.mu.Unlock()

	// Update event counter
	pa.eventCounters[event.Type]++

	switch event.Type {
	case events.EventPerfFunction:
		pa.processFunctionEvent(event)
	case events.EventPerfMemory:
		pa.processMemoryEvent(event)
	}

	return nil
}

func (pa *PerformanceAggregator) processFunctionEvent(event *events.Event) {
	fnEvent, ok := event.Data.(*events.PerfFunctionEvent)
	if !ok {
		return
	}

	metrics, exists := pa.functionMetrics[fnEvent.Function]
	if !exists {
		metrics = &FunctionMetrics{
			Name:    fnEvent.Function,
			MinTime: time.Duration(fnEvent.DurationNs),
		}
		pa.functionMetrics[fnEvent.Function] = metrics
	}

	// Update metrics
	metrics.CallCount += fnEvent.Count
	metrics.TotalTime += time.Duration(fnEvent.DurationNs)
	metrics.LastCalled = event.Timestamp

	if time.Duration(fnEvent.DurationNs) < metrics.MinTime {
		metrics.MinTime = time.Duration(fnEvent.DurationNs)
	}

	if time.Duration(fnEvent.DurationNs) > metrics.MaxTime {
		metrics.MaxTime = time.Duration(fnEvent.DurationNs)
	}

	if metrics.CallCount > 0 {
		metrics.AvgTime = metrics.TotalTime / time.Duration(metrics.CallCount)
	}
}

func (pa *PerformanceAggregator) processMemoryEvent(event *events.Event) {
	memEvent, ok := event.Data.(*events.PerfMemoryEvent)
	if !ok {
		return
	}

	metrics, exists := pa.memoryMetrics[event.PID]
	if !exists {
		metrics = &ProcessMemoryMetrics{
			PID: event.PID,
		}
		pa.memoryMetrics[event.PID] = metrics
	}

	// Update metrics
	metrics.AllocatedTotal += memEvent.AllocatedBytes
	metrics.FreedTotal += memEvent.FreedBytes
	metrics.CurrentUsage = memEvent.CurrentUsage
	metrics.LastUpdate = event.Timestamp
}

// GenerateReport generates a performance report
func (pa *PerformanceAggregator) GenerateReport() *PerformanceReport {
	pa.mu.RLock()
	defer pa.mu.RUnlock()

	report := &PerformanceReport{
		Timestamp:       time.Now(),
		FunctionMetrics: make(map[string]*FunctionMetrics),
		MemoryMetrics:   make(map[uint32]*ProcessMemoryMetrics),
		EventCounters:   make(map[int]int64),
	}

	// Copy function metrics
	for name, metrics := range pa.functionMetrics {
		report.FunctionMetrics[name] = &FunctionMetrics{
			Name:       metrics.Name,
			CallCount:  metrics.CallCount,
			TotalTime:  metrics.TotalTime,
			MinTime:    metrics.MinTime,
			MaxTime:    metrics.MaxTime,
			AvgTime:    metrics.AvgTime,
			LastCalled: metrics.LastCalled,
		}
	}

	// Copy memory metrics
	for pid, metrics := range pa.memoryMetrics {
		report.MemoryMetrics[pid] = &ProcessMemoryMetrics{
			PID:            metrics.PID,
			AllocatedTotal: metrics.AllocatedTotal,
			FreedTotal:     metrics.FreedTotal,
			CurrentUsage:   metrics.CurrentUsage,
			LastUpdate:     metrics.LastUpdate,
		}
	}

	// Copy event counters
	for eventType, count := range pa.eventCounters {
		report.EventCounters[eventType] = count
	}

	// Generate summary
	report.Summary = pa.generateSummary()

	return report
}

func (pa *PerformanceAggregator) generateSummary() ReportSummary {
	summary := ReportSummary{
		TopFunctions: make([]string, 0, 5),
	}

	var totalFunctionCalls uint64
	var totalEvents int64
	var totalMemoryAlloc uint64
	var totalFunctionTime time.Duration

	// Calculate totals
	for _, metrics := range pa.functionMetrics {
		totalFunctionCalls += metrics.CallCount
		totalFunctionTime += metrics.TotalTime
	}

	for _, count := range pa.eventCounters {
		totalEvents += count
	}

	for _, metrics := range pa.memoryMetrics {
		totalMemoryAlloc += metrics.AllocatedTotal
	}

	summary.TotalEvents = totalEvents
	summary.TotalFunctionCalls = totalFunctionCalls
	summary.TotalMemoryAlloc = totalMemoryAlloc

	if totalFunctionCalls > 0 {
		summary.AvgFunctionTime = totalFunctionTime / time.Duration(totalFunctionCalls)
	}

	// Find top functions (by call count)
	type funcCount struct {
		name  string
		count uint64
	}

	funcCounts := make([]funcCount, 0, len(pa.functionMetrics))
	for name, metrics := range pa.functionMetrics {
		funcCounts = append(funcCounts, funcCount{name, metrics.CallCount})
	}

	// Sort by call count (simple bubble sort for small datasets)
	for i := 0; i < len(funcCounts)-1; i++ {
		for j := 0; j < len(funcCounts)-i-1; j++ {
			if funcCounts[j].count < funcCounts[j+1].count {
				funcCounts[j], funcCounts[j+1] = funcCounts[j+1], funcCounts[j]
			}
		}
	}

	// Take top 5
	for i := 0; i < len(funcCounts) && i < 5; i++ {
		summary.TopFunctions = append(summary.TopFunctions, funcCounts[i].name)
	}

	return summary
}

// Reset resets all metrics
func (pa *PerformanceAggregator) Reset() {
	pa.mu.Lock()
	defer pa.mu.Unlock()

	pa.functionMetrics = make(map[string]*FunctionMetrics)
	pa.memoryMetrics = make(map[uint32]*ProcessMemoryMetrics)
	pa.eventCounters = make(map[int]int64)
}

// GetFunctionMetrics returns metrics for a specific function
func (pa *PerformanceAggregator) GetFunctionMetrics(name string) (*FunctionMetrics, bool) {
	pa.mu.RLock()
	defer pa.mu.RUnlock()

	metrics, exists := pa.functionMetrics[name]
	if !exists {
		return nil, false
	}

	// Return a copy
	copy := *metrics
	return &copy, true
}

// GetMemoryMetrics returns metrics for a specific process
func (pa *PerformanceAggregator) GetMemoryMetrics(pid uint32) (*ProcessMemoryMetrics, bool) {
	pa.mu.RLock()
	defer pa.mu.RUnlock()

	metrics, exists := pa.memoryMetrics[pid]
	if !exists {
		return nil, false
	}

	// Return a copy
	copy := *metrics
	return &copy, true
}