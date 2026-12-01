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
	"net/http"
	"time"

	client "github.com/attestantio/go-builder-client"
	"github.com/attestantio/go-builder-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// ExecutionPayloadBid obtains an execution payload bid.
func (s *Service) ExecutionPayloadBid(ctx context.Context,
	opts *api.ExecutionPayloadBidOpts,
) (
	*api.Response[*gloas.SignedExecutionPayloadBid],
	error,
) {
	ctx, span := otel.Tracer("attestantio.go-builder-client.http").Start(ctx, "ExecutionPayloadBid", trace.WithAttributes(
		attribute.String("relay", s.Address()),
	))
	defer span.End()

	if opts == nil {
		return nil, client.ErrNoOptions
	}

	span.SetAttributes(attribute.Int64("slot", int64(opts.Slot)))

	var emptyHash phase0.Hash32
	if bytes.Equal(opts.ParentHash[:], emptyHash[:]) {
		return nil, errors.Join(errors.New("no parent hash specified"), client.ErrInvalidOptions)
	}

	var emptyRoot phase0.Root
	if bytes.Equal(opts.ParentRoot[:], emptyRoot[:]) {
		return nil, errors.Join(errors.New("no parent root specified"), client.ErrInvalidOptions)
	}

	var emptyPubKey phase0.BLSPubKey
	if bytes.Equal(opts.ProposerPubkey[:], emptyPubKey[:]) {
		return nil, errors.Join(errors.New("no proposer public key specified"), client.ErrInvalidOptions)
	}

	if opts.Auth == nil {
		return nil, errors.Join(errors.New("no request auth specified"), client.ErrInvalidOptions)
	}

	authJSON, err := opts.Auth.MarshalJSON()
	if err != nil {
		return nil, errors.Join(errors.New("failed to marshal request auth"), err)
	}

	timeout := s.timeout
	if opts.Common.Timeout != 0 {
		timeout = opts.Common.Timeout
	}

	headers := map[string]string{
		"Date-Milliseconds":     fmt.Sprintf("%d", time.Now().UnixMilli()),
		"X-Timeout-Ms":          fmt.Sprintf("%d", timeout.Milliseconds()),
		"Eth-Consensus-Version": "gloas",
	}

	endpoint := fmt.Sprintf("/eth/v1/builder/execution_payload_bid/%d/%#x/%#x/%#x",
		opts.Slot, opts.ParentHash[:], opts.ParentRoot[:], opts.ProposerPubkey[:])

	httpResponse, err := s.post(ctx,
		endpoint,
		"",
		&opts.Common,
		bytes.NewReader(authJSON),
		ContentTypeJSON,
		headers,
		true,
	)
	if err != nil {
		return nil, errors.Join(errors.New("failed to request execution payload bid"), err)
	}

	if httpResponse.statusCode == http.StatusNoContent {
		// This is a valid response when the builder has no bid.
		return &api.Response[*gloas.SignedExecutionPayloadBid]{
			Data:     nil,
			Metadata: metadataFromHeaders(httpResponse.headers),
		}, nil
	}

	response := &api.Response[*gloas.SignedExecutionPayloadBid]{
		Metadata: metadataFromHeaders(httpResponse.headers),
	}

	switch httpResponse.contentType {
	case ContentTypeSSZ:
		response.Data = &gloas.SignedExecutionPayloadBid{}
		err = response.Data.UnmarshalSSZ(httpResponse.body)
	case ContentTypeJSON:
		response.Data, _, err = decodeJSONResponse(bytes.NewReader(httpResponse.body), &gloas.SignedExecutionPayloadBid{})
	default:
		return nil, fmt.Errorf("unhandled content type %v", httpResponse.contentType)
	}

	if err != nil {
		return nil, errors.Join(errors.New("failed to decode execution payload bid"), err)
	}

	if response.Data == nil || response.Data.Message == nil {
		return nil, errors.New("execution payload bid has no message")
	}

	if !bytes.Equal(response.Data.Message.ParentBlockHash[:], opts.ParentHash[:]) {
		return nil, errors.New("parent hash mismatch")
	}

	if !bytes.Equal(response.Data.Message.ParentBlockRoot[:], opts.ParentRoot[:]) {
		return nil, errors.New("parent root mismatch")
	}

	if response.Data.Message.Slot != opts.Slot {
		return nil, errors.New("slot mismatch")
	}

	span.SetAttributes(attribute.Int64("value", int64(response.Data.Message.Value)))

	return response, nil
}
