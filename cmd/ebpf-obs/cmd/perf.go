package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ebpf-observability/framework/pkg/aggregator"
	"github.com/ebpf-observability/framework/pkg/exporter"
	"github.com/ebpf-observability/framework/pkg/loader"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// perfCmd represents the perf command
var perfCmd = &cobra.Command{
	Use:   "perf",
	Short: "Monitor performance metrics",
	Long: `Monitor performance metrics including function execution times,
memory allocation, and system performance indicators.`,
	Run: func(cmd *cobra.Command, args []string) {
		runPerformanceMonitoring()
	},
}

func init() {
	rootCmd.AddCommand(perfCmd)

	// Performance-specific flags
	perfCmd.Flags().StringSliceP("functions", "f", []string{"do_fork", "schedule"}, "functions to monitor")
	perfCmd.Flags().BoolP("memory", "m", true, "monitor memory allocation")
	perfCmd.Flags().BoolP("report", "r", false, "generate performance report")
	perfCmd.Flags().StringP("output-file", "o", "", "output file for reports")
	perfCmd.Flags().IntP("interval", "i", 5, "reporting interval in seconds")
	perfCmd.Flags().IntP("buffer-size", "b", 1000, "event buffer size")

	// Bind to viper
	viper.BindPFlag("perf.functions", perfCmd.Flags().Lookup("functions"))
	viper.BindPFlag("perf.memory", perfCmd.Flags().Lookup("memory"))
	viper.BindPFlag("perf.report", perfCmd.Flags().Lookup("report"))
	viper.BindPFlag("perf.output_file", perfCmd.Flags().Lookup("output-file"))
	viper.BindPFlag("perf.interval", perfCmd.Flags().Lookup("interval"))
	viper.BindPFlag("perf.buffer_size", perfCmd.Flags().Lookup("buffer-size"))
}

func runPerformanceMonitoring() {
	fmt.Println("Starting performance monitoring...")
	fmt.Printf("Functions: %v\n", viper.GetStringSlice("perf.functions"))
	fmt.Printf("Memory monitoring: %t\n", viper.GetBool("perf.memory"))

	// Initialize eBPF loader
	ebpfLoader, err := loader.NewEBPFLoader()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create eBPF loader: %v\n", err)
		os.Exit(1)
	}

	// Load performance eBPF programs
	if err := ebpfLoader.LoadPerformancePrograms(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load performance programs: %v\n", err)
		os.Exit(1)
	}

	// Initialize exporter
	outputFormat := viper.GetString("output")
	exp, err := exporter.NewExporter(outputFormat)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create exporter: %v\n", err)
		os.Exit(1)
	}

	// Initialize aggregator for performance metrics
	agg := aggregator.NewPerformanceAggregator()

	// Start event processing
	eventChan := make(chan []byte, viper.GetInt("perf.buffer_size"))
	
	// Start reading events from eBPF
	go func() {
		if err := ebpfLoader.ReadEvents(eventChan); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading events: %v\n", err)
		}
	}()

	// Start processing events
	go func() {
		for event := range eventChan {
			if err := agg.ProcessEvent(event); err != nil {
				fmt.Fprintf(os.Stderr, "Error processing event: %v\n", err)
			}
		}
	}()

	// Start periodic reporting if requested
	if viper.GetBool("perf.report") {
		interval := time.Duration(viper.GetInt("perf.interval")) * time.Second
		ticker := time.NewTicker(interval)
		
		go func() {
			for {
				select {
				case <-ticker.C:
					report := agg.GenerateReport()
					if err := exp.ExportPerformanceReport(report); err != nil {
						fmt.Fprintf(os.Stderr, "Error exporting report: %v\n", err)
					}
				}
			}
		}()
	}

	// Wait for interrupt signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nStopping performance monitoring...")
	
	// Generate final report if requested
	if viper.GetBool("perf.report") {
		fmt.Println("Generating final report...")
		report := agg.GenerateReport()
		if err := exp.ExportPerformanceReport(report); err != nil {
			fmt.Fprintf(os.Stderr, "Error exporting final report: %v\n", err)
		}
	}

	ebpfLoader.Close()
	exp.Close()
}