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
	"encoding/json"
	"errors"

	client "github.com/attestantio/go-builder-client"
	"github.com/attestantio/go-builder-client/api"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// SubmitBeaconBlock submits a signed beacon block to the builder whose bid it commits to.
func (s *Service) SubmitBeaconBlock(ctx context.Context,
	opts *api.SubmitBeaconBlockOpts,
) error {
	ctx, span := otel.Tracer("attestantio.go-builder-client.http").Start(ctx, "SubmitBeaconBlock", trace.WithAttributes(
		attribute.String("relay", s.Address()),
	))
	defer span.End()

	if opts == nil {
		return client.ErrNoOptions
	}

	if opts.Block == nil || opts.Block.Message == nil {
		return errors.Join(errors.New("no block specified"), client.ErrInvalidOptions)
	}

	specJSON, err := json.Marshal(opts.Block)
	if err != nil {
		return errors.Join(errors.New("failed to marshal JSON"), err)
	}

	_, err = s.post(ctx,
		"/eth/v1/builder/beacon_blocks",
		"",
		&opts.Common,
		bytes.NewReader(specJSON),
		ContentTypeJSON,
		map[string]string{"Eth-Consensus-Version": "gloas"},
		false,
	)
	if err != nil {
		return errors.Join(errors.New("failed to submit beacon block"), err)
	}

	return nil
}
