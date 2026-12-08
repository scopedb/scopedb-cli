// Copyright 2026 ScopeDB, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package command

import (
	"fmt"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	scopedb "github.com/scopedb/goscopedb"
	"github.com/scopedb/scopedb-cli/internal/output"
	"github.com/spf13/cobra"
)

func (a *app) newCatalogStatsCommand() *cobra.Command {
	var options catalogOptions
	resource := catalogResource{Kind: "table"}
	command := &cobra.Command{
		Use: "stats --table DB.SCHEMA.TABLE", Short: "Show a table's row count and storage sizes", Args: exactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateStructuredFormat(options.format); err != nil {
				return err
			}
			if options.requestTimeout < 0 {
				return usageError("--request-timeout must not be negative")
			}
			if resource.Name == "" {
				return usageError("provide --table DB.SCHEMA.TABLE")
			}
			names, err := resource.names()
			if err != nil {
				return err
			}
			client, err := a.catalogReadClient(cmd)
			if err != nil {
				return err
			}
			defer client.Close()
			target := client.Table(names[2])
			target.Database, target.Schema = names[0], names[1]
			ctx, cancel := timeoutContext(cmd.Context(), options.requestTimeout)
			defer cancel()
			stats, err := target.Stats(ctx)
			if err != nil {
				return err
			}
			name := formatCatalogName(names...)
			if options.format == structuredFormatJSON {
				return writeJSON(a.out, struct {
					Table string `json:"table"`
					scopedb.TableStats
				}{name, stats})
			}
			t := output.NewTable("FIELD", "VALUE")
			t.AppendRows([]table.Row{
				{"Table", name},
				{"Rows", stats.NumRows},
				{"Compressed size", formatBytes(stats.CompressedBytes)},
				{"Uncompressed size", formatBytes(stats.UncompressedBytes)},
			})
			return output.WriteTable(a.out, t)
		},
	}
	command.Flags().StringVar(&resource.Name, "table", "", "fully qualified table name")
	command.Flags().StringVar(&options.format, "format", structuredFormatTable, "output format: table or json")
	command.Flags().DurationVar(&options.requestTimeout, "request-timeout", 5*time.Minute, "timeout for each catalog request; 0 disables the request limit")
	return command
}

func formatBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	size := float64(n) / 1024
	unit := 0
	for size >= 1024 {
		size /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %s", size, [...]string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}[unit])
}
