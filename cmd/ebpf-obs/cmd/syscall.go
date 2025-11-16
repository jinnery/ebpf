package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ebpf-observability/framework/pkg/exporter"
	"github.com/ebpf-observability/framework/pkg/loader"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// syscallCmd represents the syscall command
var syscallCmd = &cobra.Command{
	Use:   "syscall",
	Short: "Trace system calls",
	Long: `Trace system calls in real-time.
This command monitors system calls like open, read, write, connect, etc.`,
	Run: func(cmd *cobra.Command, args []string) {
		runSyscallTracing()
	},
}

func init() {
	rootCmd.AddCommand(syscallCmd)

	// Syscall-specific flags
	syscallCmd.Flags().StringSliceP("trace", "t", []string{"open", "read", "write"}, "system calls to trace")
	syscallCmd.Flags().BoolP("files", "f", true, "trace file operations")
	syscallCmd.Flags().BoolP("network", "n", false, "trace network operations")
	syscallCmd.Flags().StringP("filter", "F", "", "filter by filename pattern")
	syscallCmd.Flags().IntP("buffer-size", "b", 1000, "event buffer size")

	// Bind to viper
	viper.BindPFlag("syscall.trace", syscallCmd.Flags().Lookup("trace"))
	viper.BindPFlag("syscall.files", syscallCmd.Flags().Lookup("files"))
	viper.BindPFlag("syscall.network", syscallCmd.Flags().Lookup("network"))
	viper.BindPFlag("syscall.filter", syscallCmd.Flags().Lookup("filter"))
	viper.BindPFlag("syscall.buffer_size", syscallCmd.Flags().Lookup("buffer-size"))
}

func runSyscallTracing() {
	fmt.Println("Starting system call tracing...")
	fmt.Printf("PID: %d\n", viper.GetInt("pid"))
	fmt.Printf("Syscalls: %v\n", viper.GetStringSlice("syscall.trace"))

	// Initialize eBPF loader
	ebpfLoader, err := loader.NewEBPFLoader()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create eBPF loader: %v\n", err)
		os.Exit(1)
	}

	// Load syscall eBPF programs
	if viper.GetBool("syscall.files") {
		if err := ebpfLoader.LoadFileSyscallPrograms(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to load file syscall programs: %v\n", err)
			os.Exit(1)
		}
	}

	if viper.GetBool("syscall.network") {
		if err := ebpfLoader.LoadNetworkSyscallPrograms(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to load network syscall programs: %v\n", err)
			os.Exit(1)
		}
	}

	// Initialize exporter
	outputFormat := viper.GetString("output")
	exp, err := exporter.NewExporter(outputFormat)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create exporter: %v\n", err)
		os.Exit(1)
	}

	// Start event processing
	eventChan := make(chan []byte, viper.GetInt("syscall.buffer_size"))
	
	// Start reading events from eBPF
	go func() {
		if err := ebpfLoader.ReadEvents(eventChan); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading events: %v\n", err)
		}
	}()

	// Start processing events
	go func() {
		for event := range eventChan {
			if err := exp.ExportSyscallEvent(event); err != nil {
				fmt.Fprintf(os.Stderr, "Error exporting event: %v\n", err)
			}
		}
	}()

	// Wait for interrupt signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nStopping system call tracing...")
	ebpfLoader.Close()
	exp.Close()
}