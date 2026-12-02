package aliyun

import (
	"context"
	"fmt"
)

func (c *Client) read(ctx context.Context, action string, args fields) (fields, error) {
	switch action {
	case "DescribeControlPolicy":
		return rpc(ctx, action, args, c.cloud.DescribeControlPolicyWithContext)
	case "DescribeVpcFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.DescribeVpcFirewallControlPolicyWithContext)
	case "DescribeNatFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.DescribeNatFirewallControlPolicyWithContext)
	case "DescribeAddressBook":
		return rpc(ctx, action, args, c.cloud.DescribeAddressBookWithContext)
	case "DescribeAssetList":
		return rpc(ctx, action, args, c.cloud.DescribeAssetListWithContext)
	case "DescribePolicyAdvancedConfig":
		return rpc(ctx, action, args, c.cloud.DescribePolicyAdvancedConfigWithContext)
	case "DescribeVpcFirewallAclGroupList":
		return rpc(ctx, action, args, c.cloud.DescribeVpcFirewallAclGroupListWithContext)
	case "DescribeNatFirewallAclGroupList":
		return rpc(ctx, action, args, c.cloud.DescribeNatFirewallAclGroupListWithContext)
	case "DescribeNatFirewallList":
		return rpc(ctx, action, args, c.cloud.DescribeNatFirewallListWithContext)
	case "DescribeNatFirewallPolicyPriorUsed":
		return rpc(ctx, action, args, c.cloud.DescribeNatFirewallPolicyPriorUsedWithContext)
	case "DescribeVpcFirewallPolicyPriorUsed":
		return rpc(ctx, action, args, c.cloud.DescribeVpcFirewallPolicyPriorUsedWithContext)
	case "DescribeTrFirewallsV2List":
		return rpc(ctx, action, args, c.cloud.DescribeTrFirewallsV2ListWithContext)
	case "DescribeTrFirewallV2RoutePolicyList":
		return rpc(ctx, action, args, c.cloud.DescribeTrFirewallV2RoutePolicyListWithContext)
	case "DescribeVpcFirewallList":
		return rpc(ctx, action, args, c.cloud.DescribeVpcFirewallListWithContext)
	case "DescribeVpcFirewallCenList":
		return rpc(ctx, action, args, c.cloud.DescribeVpcFirewallCenListWithContext)
	case "DescribeTrafficLog":
		return rpc(ctx, action, args, c.cloud.DescribeTrafficLogWithContext)
	default:
		return nil, fmt.Errorf("unsupported Alibaba Cloud operation %q", action)
	}
}

func (c *Client) write(ctx context.Context, action string, args fields) (fields, error) {
	switch action {
	case "AddControlPolicy":
		return rpc(ctx, action, args, c.cloud.AddControlPolicyWithContext)
	case "ModifyControlPolicy":
		return rpc(ctx, action, args, c.cloud.ModifyControlPolicyWithContext)
	case "DeleteControlPolicy":
		return rpc(ctx, action, args, c.cloud.DeleteControlPolicyWithContext)
	case "ModifyControlPolicyPriority":
		return rpc(ctx, action, args, c.cloud.ModifyControlPolicyPriorityWithContext)
	case "CreateVpcFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.CreateVpcFirewallControlPolicyWithContext)
	case "ModifyVpcFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.ModifyVpcFirewallControlPolicyWithContext)
	case "DeleteVpcFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.DeleteVpcFirewallControlPolicyWithContext)
	case "ModifyVpcFirewallControlPolicyPosition":
		return rpc(ctx, action, args, c.cloud.ModifyVpcFirewallControlPolicyPositionWithContext)
	case "CreateNatFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.CreateNatFirewallControlPolicyWithContext)
	case "ModifyNatFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.ModifyNatFirewallControlPolicyWithContext)
	case "DeleteNatFirewallControlPolicy":
		return rpc(ctx, action, args, c.cloud.DeleteNatFirewallControlPolicyWithContext)
	case "ModifyNatFirewallControlPolicyPosition":
		return rpc(ctx, action, args, c.cloud.ModifyNatFirewallControlPolicyPositionWithContext)
	case "AddAddressBook":
		return rpc(ctx, action, args, c.cloud.AddAddressBookWithContext)
	case "ModifyAddressBook":
		return rpc(ctx, action, args, c.cloud.ModifyAddressBookWithContext)
	case "DeleteAddressBook":
		return rpc(ctx, action, args, c.cloud.DeleteAddressBookWithContext)
	default:
		return nil, fmt.Errorf("unsupported Alibaba Cloud operation %q", action)
	}
}

func (c *Client) gateway(ctx context.Context, action string, args fields) (fields, error) {
	switch action {
	case "DescribeNatGateways":
		return rpc(ctx, action, args, c.network.DescribeNatGatewaysWithContext)
	case "DescribeForwardTableEntries":
		return rpc(ctx, action, args, c.network.DescribeForwardTableEntriesWithContext)
	case "DescribeSnatTableEntries":
		return rpc(ctx, action, args, c.network.DescribeSnatTableEntriesWithContext)
	case "DescribeVSwitchAttributes":
		return rpc(ctx, action, args, c.network.DescribeVSwitchAttributesWithContext)
	default:
		return nil, fmt.Errorf("unsupported Alibaba Cloud operation %q", action)
	}
}
