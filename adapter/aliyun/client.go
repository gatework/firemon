package aliyun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	fw "github.com/alibabacloud-go/cloudfw-20171207/v12/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	sts "github.com/alibabacloud-go/sts-20150401/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	vpc "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/aliyun/credentials-go/credentials"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// Client uses the same credentials for STS, Cloud Firewall and the regional VPC.
type Client struct {
	cloud    *fw.Client
	identity *sts.Client
	network  *vpc.Client
	region   string
}

var regionID = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// New resolves credentials with the official default provider chain. The region
// identifies the assets and VPC service. Cloud Firewall uses a shared control plane.
func New(region string) (*Client, error) {
	if !regionID.MatchString(region) {
		return nil, errors.New("invalid Alibaba Cloud region")
	}
	cred, err := credentials.NewCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("initialize Alibaba Cloud credential chain: %w", err)
	}
	cfg := (&openapi.Config{}).SetRegionId(region).SetCredential(cred).SetConnectTimeout(5000).SetReadTimeout(20000)
	cfg.RetryOptions = &dara.RetryOptions{Retryable: false, MaxAttempts: 1}
	return newClient(region, cfg)
}

func newClient(region string, cfg *openapi.Config) (*Client, error) {
	cloudConfig := *cfg
	// The published Cloudfw endpoint table lists the central public endpoint
	// for Hangzhou. The v12.0.0 generated table still uses a regional hostname.
	if region == "cn-hangzhou" && cfg.Endpoint == nil {
		cloudConfig.SetEndpoint("cloudfw.aliyuncs.com")
	}
	c, err := fw.NewClient(&cloudConfig)
	if err != nil {
		return nil, fmt.Errorf("initialize Cloud Firewall: %w", err)
	}
	s, err := sts.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("initialize STS: %w", err)
	}
	v, err := vpc.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("initialize VPC: %w", err)
	}
	return &Client{cloud: c, identity: s, network: v, region: region}, nil
}

func options() *dara.RuntimeOptions { return (&dara.RuntimeOptions{}).SetAutoretry(false) }

func (c *Client) verify(ctx context.Context, t vendor.Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.Region != c.region {
		return errors.New("target region differs from client region")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify cloud identity: %w", err)
	}
	// STS v2 has no context overload for this parameterless operation. Use its
	// underlying context-aware client with the same generated operation metadata.
	p := &openapi.Params{
		Action:      new("GetCallerIdentity"),
		Version:     new("2015-04-01"),
		Protocol:    new("HTTPS"),
		Pathname:    new("/"),
		Method:      new("POST"),
		AuthType:    new("AK"),
		Style:       new("RPC"),
		ReqBodyType: new("formData"),
		BodyType:    new("json"),
	}
	reply, err := c.identity.CallApiWithCtx(ctx, p, &openapi.OpenApiRequest{}, options())
	if err != nil {
		return apiError(ctx, "GetCallerIdentity", err)
	}
	var resp sts.GetCallerIdentityResponse
	if err := dara.Convert(reply, &resp); err != nil {
		return fmt.Errorf("decode STS identity: %w", err)
	}
	if resp.Body == nil || resp.Body.AccountId == nil || *resp.Body.AccountId != t.AccountID {
		return errors.New("STS identity does not match target account")
	}
	return nil
}

type fields map[string]any

// Keep credentials and SDK diagnostic request bodies out of operational reports.
func apiError(ctx context.Context, action string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", action, ctx.Err())
	}
	var e interface{ GetCode() *string }
	if errors.As(err, &e) && e.GetCode() != nil {
		var request interface{ GetRequestId() *string }
		if errors.As(err, &request) && request.GetRequestId() != nil {
			return fmt.Errorf("%s: Alibaba Cloud error %s (request %s)", action, *e.GetCode(), *request.GetRequestId())
		}
		return fmt.Errorf("%s: Alibaba Cloud error %s", action, *e.GetCode())
	}
	return fmt.Errorf("%s: Alibaba Cloud request failed (%T)", action, err)
}

// rpc adapts the distinct generated request/response types to their common
// JSON wire fields. Unknown request fields fail before a signed request is sent.
func rpc[Q, R any](ctx context.Context, action string, input fields, call func(context.Context, *Q, *dara.RuntimeOptions) (*R, error)) (fields, error) {
	data, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("%w: %s parameters: %w", ErrNotSent, action, err)
	}
	var req Q
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil {
		return nil, fmt.Errorf("%w: %s parameters: %w", ErrNotSent, action, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNotSent, action, err)
	}
	res, err := call(ctx, &req, options())
	if err != nil {
		return nil, apiError(ctx, action, err)
	}
	data, err = json.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("%s response: %w", action, err)
	}
	var out struct{ Body fields }
	d = json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&out); err != nil {
		return nil, fmt.Errorf("%s response: %w", action, err)
	}
	if out.Body == nil || value(out.Body, "RequestId") == "" {
		return nil, fmt.Errorf("%s: incomplete response (missing request ID)", action)
	}
	return out.Body, nil
}

func value(f fields, k string) string {
	switch v := f[k].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}
