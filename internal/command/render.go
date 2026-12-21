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
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
)

const (
	structuredFormatTable = "table"
	structuredFormatJSON  = "json"
	structuredFormatText  = "text"
)

func validateStructuredFormat(value string) error {
	if value != structuredFormatTable && value != structuredFormatJSON {
		return usageError(fmt.Sprintf("unsupported format %q; use table or json", value))
	}
	return nil
}

func validateTextFormat(value string) error {
	if value != structuredFormatText && value != structuredFormatJSON {
		return usageError(fmt.Sprintf("unsupported format %q; use text or json", value))
	}
	return nil
}

func validateListLimit(limit int) error {
	if limit < 0 {
		return usageError("--limit must not be negative")
	}
	return nil
}

func limitedResults[T any](values []T, limit int) []T {
	if limit > 0 && len(values) > limit {
		return values[:limit]
	}
	return values
}

func resolveByIDOrUniqueName[T any](values []T, value string, id, name func(T) string, resource, listCommand string) (T, error) {
	var zero T
	for _, item := range values {
		if id(item) == value {
			return item, nil
		}
	}
	var matches []T
	for _, item := range values {
		if name(item) == value {
			matches = append(matches, item)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return zero, clierror.WithHint(
			clierror.New(clierror.ExitNotFound, resource+" was not found"),
			"use an ID from '"+listCommand+"'",
		)
	default:
		return zero, usageError(resource + " name is ambiguous; use its ID from '" + listCommand + "'")
	}
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func optionalTime(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return value.UTC().Format(time.RFC3339)
}

func joinList(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}
