// Private-only landing zone for installing tenantgate into a customer's AWS account.
//
// Design goals (the hard part of customer-controlled deployments):
//  * No internet egress: no Internet Gateway, no NAT. Nodes pull images and talk to
//    AWS APIs through VPC interface/gateway endpoints only.
//  * Customer-owned encryption: one KMS key (rotation on) encrypts EKS secrets,
//    node volumes, the ECR repository and CloudWatch logs.
//  * Least-privilege IAM: the gateway pod gets an IRSA role scoped to exactly what
//    it needs; nothing uses static credentials.
//  * Private control plane: the EKS API endpoint is not exposed publicly.
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";

const cfg = new pulumi.Config();
const customer = cfg.require("customer");
const cidr = cfg.get("cidr") ?? "10.40.0.0/16";
const name = `tenantgate-${customer}`;
const tags = { "tenantgate:customer": customer, "tenantgate:managed-by": "pulumi" };

const account = aws.getCallerIdentityOutput();
const region = aws.getRegionOutput();
const azs = aws.getAvailabilityZonesOutput({ state: "available" });

// ---------- KMS: customer-managed key for everything at rest ----------
const key = new aws.kms.Key(`${name}-key`, {
    description: `tenantgate ${customer}: EKS secrets, EBS, ECR, logs`,
    enableKeyRotation: true,
    deletionWindowInDays: 30,
    policy: pulumi.jsonStringify({
        Version: "2012-10-17",
        Statement: [
            { Sid: "AccountAdmin", Effect: "Allow", Principal: { AWS: pulumi.interpolate`arn:aws:iam::${account.accountId}:root` }, Action: "kms:*", Resource: "*" },
            { Sid: "CloudWatchLogs", Effect: "Allow", Principal: { Service: pulumi.interpolate`logs.${region.name}.amazonaws.com` },
              Action: ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"], Resource: "*" },
        ],
    }),
    tags,
});
new aws.kms.Alias(`${name}-alias`, { name: `alias/${name}`, targetKeyId: key.keyId });

// ---------- Network: private subnets only, no IGW / NAT ----------
const vpc = new aws.ec2.Vpc(`${name}-vpc`, { cidrBlock: cidr, enableDnsHostnames: true, enableDnsSupport: true, tags: { ...tags, Name: name } });

const subnets = [0, 1, 2].map(i => new aws.ec2.Subnet(`${name}-private-${i}`, {
    vpcId: vpc.id,
    cidrBlock: cidr.replace(/^(\d+\.\d+)\.\d+\.\d+\/\d+$/, `$1.${i * 32}.0/19`),
    availabilityZone: azs.names[i],
    mapPublicIpOnLaunch: false,
    tags: { ...tags, Name: `${name}-private-${i}`, "kubernetes.io/role/internal-elb": "1" },
}));
const rt = new aws.ec2.RouteTable(`${name}-private-rt`, { vpcId: vpc.id, tags }); // local route only
subnets.forEach((s, i) => new aws.ec2.RouteTableAssociation(`${name}-rta-${i}`, { subnetId: s.id, routeTableId: rt.id }));

const endpointSg = new aws.ec2.SecurityGroup(`${name}-endpoints`, {
    vpcId: vpc.id,
    description: "HTTPS from inside the VPC to AWS interface endpoints",
    ingress: [{ protocol: "tcp", fromPort: 443, toPort: 443, cidrBlocks: [cidr] }],
    egress: [{ protocol: "-1", fromPort: 0, toPort: 0, cidrBlocks: [cidr] }],
    tags,
});
// Everything EKS nodes need without internet access.
for (const svc of ["ecr.api", "ecr.dkr", "sts", "logs", "ec2", "eks", "eks-auth", "elasticloadbalancing", "kms"]) {
    new aws.ec2.VpcEndpoint(`${name}-vpce-${svc.replace(/\./g, "-")}`, {
        vpcId: vpc.id,
        serviceName: pulumi.interpolate`com.amazonaws.${region.name}.${svc}`,
        vpcEndpointType: "Interface",
        privateDnsEnabled: true,
        subnetIds: subnets.map(s => s.id),
        securityGroupIds: [endpointSg.id],
        tags,
    });
}
new aws.ec2.VpcEndpoint(`${name}-vpce-s3`, {      // ECR image layers live in S3
    vpcId: vpc.id, serviceName: pulumi.interpolate`com.amazonaws.${region.name}.s3`,
    vpcEndpointType: "Gateway", routeTableIds: [rt.id], tags,
});

// ---------- ECR: immutable, scanned, KMS-encrypted ----------
const repo = new aws.ecr.Repository(`${name}-repo`, {
    name: `${name}/tenantgate`,
    imageTagMutability: "IMMUTABLE",
    imageScanningConfiguration: { scanOnPush: true },
    encryptionConfigurations: [{ encryptionType: "KMS", kmsKey: key.arn }],
    tags,
});

// ---------- EKS: private API endpoint, envelope-encrypted secrets ----------
const clusterRole = new aws.iam.Role(`${name}-cluster-role`, {
    assumeRolePolicy: aws.iam.assumeRolePolicyForPrincipal({ Service: "eks.amazonaws.com" }), tags,
});
new aws.iam.RolePolicyAttachment(`${name}-cluster-policy`, { role: clusterRole.name, policyArn: "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy" });

const logGroup = new aws.cloudwatch.LogGroup(`${name}-eks-logs`, {
    name: `/aws/eks/${name}/cluster`, retentionInDays: 365, kmsKeyId: key.arn, tags,
});

const cluster = new aws.eks.Cluster(name, {
    name,
    roleArn: clusterRole.arn,
    version: "1.31",
    vpcConfig: { subnetIds: subnets.map(s => s.id), endpointPrivateAccess: true, endpointPublicAccess: false },
    encryptionConfig: { resources: ["secrets"], provider: { keyArn: key.arn } },
    enabledClusterLogTypes: ["api", "audit", "authenticator"],
    accessConfig: { authenticationMode: "API" },
    tags,
}, { dependsOn: [logGroup] });

const nodeRole = new aws.iam.Role(`${name}-node-role`, {
    assumeRolePolicy: aws.iam.assumeRolePolicyForPrincipal({ Service: "ec2.amazonaws.com" }), tags,
});
["AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy", "AmazonEC2ContainerRegistryReadOnly"].forEach(p =>
    new aws.iam.RolePolicyAttachment(`${name}-node-${p}`, { role: nodeRole.name, policyArn: `arn:aws:iam::aws:policy/${p}` }));

const launchTemplate = new aws.ec2.LaunchTemplate(`${name}-nodes-lt`, {
    metadataOptions: { httpTokens: "required", httpPutResponseHopLimit: 1 },  // IMDSv2 only; pods can't reach node creds
    blockDeviceMappings: [{ deviceName: "/dev/xvda", ebs: { encrypted: "true", kmsKeyId: key.arn, volumeSize: 50, volumeType: "gp3" } }],
    tags,
});

new aws.eks.NodeGroup(`${name}-nodes`, {
    clusterName: cluster.name,
    nodeRoleArn: nodeRole.arn,
    subnetIds: subnets.map(s => s.id),
    instanceTypes: ["m6i.large"],
    scalingConfig: { minSize: 2, desiredSize: 3, maxSize: 6 },
    launchTemplate: { id: launchTemplate.id, version: pulumi.interpolate`${launchTemplate.latestVersion}` },
    tags,
});

// ---------- IRSA: least-privilege identity for the gateway pod ----------
const oidcIssuer = cluster.identities.apply(ids => ids[0].oidcs[0].issuer);
const oidc = new aws.iam.OpenIdConnectProvider(`${name}-oidc`, {
    url: oidcIssuer,
    clientIdLists: ["sts.amazonaws.com"],
    thumbprintLists: ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
    tags,
});
const issuerHost = oidcIssuer.apply(u => u.replace("https://", ""));
const gatewayRole = new aws.iam.Role(`${name}-gateway-irsa`, {
    assumeRolePolicy: pulumi.all([oidc.arn, issuerHost]).apply(([arn, host]) => JSON.stringify({
        Version: "2012-10-17",
        Statement: [{
            Effect: "Allow", Principal: { Federated: arn }, Action: "sts:AssumeRoleWithWebIdentity",
            Condition: { StringEquals: { [`${host}:sub`]: "system:serviceaccount:tenantgate:tenantgate-tenantgate", [`${host}:aud`]: "sts.amazonaws.com" } },
        }],
    })),
    tags,
});
// The gateway itself needs only to decrypt its config if it is KMS-wrapped.
new aws.iam.RolePolicy(`${name}-gateway-kms`, {
    role: gatewayRole.id,
    policy: pulumi.jsonStringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["kms:Decrypt"], Resource: key.arn }] }),
});

export const vpcId = vpc.id;
export const clusterName = cluster.name;
export const ecrRepository = repo.repositoryUrl;
export const kmsKeyArn = key.arn;
export const gatewayRoleArn = gatewayRole.arn; // -> values-vpc.yaml serviceAccount annotation
