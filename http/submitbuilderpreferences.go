// Copyright © 2026 Attestant Limited.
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

//nolint:revive,nolintlint // package name is the same as std lib; keep public API.
package http

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	client "github.com/attestantio/go-builder-client"
	"github.com/attestantio/go-builder-client/api"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// SubmitBuilderPreferences submits builder preferences.
func (s *Service) SubmitBuilderPreferences(ctx context.Context,
	opts *api.SubmitBuilderPreferencesOpts,
) error {
	ctx, span := otel.Tracer("attestantio.go-builder-client.http").Start(ctx, "SubmitBuilderPreferences", trace.WithAttributes(
		attribute.String("relay", s.Address()),
	))
	defer span.End()

	if opts == nil {
		return client.ErrNoOptions
	}

	if opts.Request == nil {
		return errors.Join(errors.New("no builder preferences request specified"), client.ErrInvalidOptions)
	}

	specJSON, err := opts.Request.MarshalJSON()
	if err != nil {
		return errors.Join(errors.New("failed to marshal JSON"), err)
	}

	_, err = s.post(ctx,
		fmt.Sprintf("/eth/v1/builder/builder_preferences/%#x", opts.ProposerPubkey[:]),
		"",
		&opts.Common,
		bytes.NewReader(specJSON),
		ContentTypeJSON,
		map[string]string{"Eth-Consensus-Version": "gloas"},
		false,
	)
	if err != nil {
		return errors.Join(errors.New("failed to submit builder preferences"), err)
	}

	return nil
}
