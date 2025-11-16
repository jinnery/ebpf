package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "ebpf-obs",
	Short: "eBPF Observability Framework",
	Long: `eBPF Observability Framework is a comprehensive monitoring tool
that uses eBPF to trace system calls, network traffic, and performance metrics
in real-time.`,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	cobra.OnInitialize(initConfig)

	// Global flags
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.ebpf-obs.yaml)")
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().String("output", "terminal", "output format (terminal, json, prometheus)")
	rootCmd.PersistentFlags().String("interface", "", "network interface to monitor")
	rootCmd.PersistentFlags().IntSlice("ports", []int{}, "specific ports to monitor")
	rootCmd.PersistentFlags().Int("pid", 0, "specific PID to monitor")
	rootCmd.PersistentFlags().StringSlice("syscalls", []string{}, "system calls to trace")
	rootCmd.PersistentFlags().StringSlice("functions", []string{}, "functions to monitor")

	// Bind flags to viper
	viper.BindPFlag("verbose", rootCmd.PersistentFlags().Lookup("verbose"))
	viper.BindPFlag("output", rootCmd.PersistentFlags().Lookup("output"))
	viper.BindPFlag("interface", rootCmd.PersistentFlags().Lookup("interface"))
	viper.BindPFlag("ports", rootCmd.PersistentFlags().Lookup("ports"))
	viper.BindPFlag("pid", rootCmd.PersistentFlags().Lookup("pid"))
	viper.BindPFlag("syscalls", rootCmd.PersistentFlags().Lookup("syscalls"))
	viper.BindPFlag("functions", rootCmd.PersistentFlags().Lookup("functions"))
}

// initConfig reads in config file and ENV variables if set.
func initConfig() {
	if cfgFile != "" {
		// Use config file from the flag.
		viper.SetConfigFile(cfgFile)
	} else {
		// Find home directory.
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)

		// Search config in home directory with name ".ebpf-obs" (without extension).
		viper.AddConfigPath(home)
		viper.AddConfigPath(".")
		viper.AddConfigPath("./configs")
		viper.SetConfigType("yaml")
		viper.SetConfigName(".ebpf-obs")
	}

	viper.AutomaticEnv() // read in environment variables that match

	// If a config file is found, read it in.
	if err := viper.ReadInConfig(); err == nil {
		if viper.GetBool("verbose") {
			fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
		}
	}
}