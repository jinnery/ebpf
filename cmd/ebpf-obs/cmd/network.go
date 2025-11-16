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

// networkCmd represents the network command
var networkCmd = &cobra.Command{
	Use:   "network",
	Short: "Monitor network connections and packets",
	Long: `Monitor network connections and packets in real-time.
This command tracks TCP/UDP connections, packet flows, and network performance metrics.`,
	Run: func(cmd *cobra.Command, args []string) {
		runNetworkMonitoring()
	},
}

func init() {
	rootCmd.AddCommand(networkCmd)

	// Network-specific flags
	networkCmd.Flags().StringP("protocol", "p", "all", "protocol to monitor (tcp, udp, all)")
	networkCmd.Flags().BoolP("packets", "k", false, "monitor individual packets")
	networkCmd.Flags().BoolP("connections", "c", true, "monitor connection events")
	networkCmd.Flags().IntP("buffer-size", "b", 1000, "event buffer size")

	// Bind to viper
	viper.BindPFlag("network.protocol", networkCmd.Flags().Lookup("protocol"))
	viper.BindPFlag("network.packets", networkCmd.Flags().Lookup("packets"))
	viper.BindPFlag("network.connections", networkCmd.Flags().Lookup("connections"))
	viper.BindPFlag("network.buffer_size", networkCmd.Flags().Lookup("buffer-size"))
}

func runNetworkMonitoring() {
	fmt.Println("Starting network monitoring...")
	fmt.Printf("Interface: %s\n", viper.GetString("interface"))
	fmt.Printf("Protocol: %s\n", viper.GetString("network.protocol"))
	fmt.Printf("Ports: %v\n", viper.GetIntSlice("ports"))

	// Initialize eBPF loader
	ebpfLoader, err := loader.NewEBPFLoader()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create eBPF loader: %v\n", err)
		os.Exit(1)
	}

	// Load network eBPF programs
	if viper.GetBool("network.connections") {
		if err := ebpfLoader.LoadNetworkPrograms(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to load network programs: %v\n", err)
			os.Exit(1)
		}
	}

	if viper.GetBool("network.packets") {
		if err := ebpfLoader.LoadPacketPrograms(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to load packet programs: %v\n", err)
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
	eventChan := make(chan []byte, viper.GetInt("network.buffer_size"))
	
	// Start reading events from eBPF
	go func() {
		if err := ebpfLoader.ReadEvents(eventChan); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading events: %v\n", err)
		}
	}()

	// Start processing events
	go func() {
		for event := range eventChan {
			if err := exp.ExportNetworkEvent(event); err != nil {
				fmt.Fprintf(os.Stderr, "Error exporting event: %v\n", err)
			}
		}
	}()

	// Wait for interrupt signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nStopping network monitoring...")
	ebpfLoader.Close()
	exp.Close()
}