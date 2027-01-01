use serde::{Deserialize, Serialize};

use crate::VerdictOutput;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachedWaitStatus {
    Active,
    Completed,
    Cancelled,
}

impl DetachedWaitStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDetachedWaitRequest {
    pub repo: String,
    pub target: serde_json::Value,
    pub timeout_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_intent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedWaitRecord {
    pub wait_id: String,
    pub owner_user_id: u64,
    pub key_id: String,
    pub repo: String,
    pub target: serde_json::Value,
    pub status: DetachedWaitStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_id: Option<String>,
    pub created_at_ms: u64,
    pub timeout_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeupDeliveryStatus {
    None,
    Pending,
    Delivered,
    Quarantined,
}

impl WakeupDeliveryStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Quarantined => "quarantined",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxItemRecord {
    pub inbox_id: String,
    pub wait_id: String,
    pub owner_user_id: u64,
    pub key_id: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub verdict: VerdictOutput,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub lease_holder: Option<String>,
    pub lease_generation: u64,
    #[serde(default)]
    pub lease_expires_at_ms: Option<u64>,
    #[serde(default)]
    pub acked_at_ms: Option<u64>,
    #[serde(default)]
    pub destination_id: Option<String>,
    pub delivery_status: WakeupDeliveryStatus,
    pub delivery_attempts: u64,
    #[serde(default)]
    pub next_delivery_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDetachedWaitResponse {
    pub wait: DetachedWaitRecord,
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_item: Option<InboxItemRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListDetachedWaitsResponse {
    pub waits: Vec<DetachedWaitRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelDetachedWaitResponse {
    pub cancelled: bool,
    pub wait: DetachedWaitRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListInboxResponse {
    pub items: Vec<InboxItemRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxClaimRequest {
    pub action: String,
    pub repo: String,
    pub consumer_id: String,
    pub lease_seconds: u64,
    pub max_items: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxClaimResponse {
    pub items: Vec<InboxItemRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxAckRequest {
    pub action: String,
    pub repo: String,
    pub inbox_id: String,
    pub lease_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxAckResponse {
    pub acked: bool,
    pub already_acked: bool,
    pub item: InboxItemRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeupDestinationStatus {
    Pending,
    Verified,
    Disabled,
}

impl WakeupDestinationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeupDestinationRecord {
    pub destination_id: String,
    pub owner_user_id: u64,
    pub url: String,
    pub host: String,
    pub label: String,
    pub status: WakeupDestinationStatus,
    pub created_at: String,
    #[serde(default)]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListDestinationsResponse {
    pub destinations: Vec<WakeupDestinationRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddDestinationRequest {
    pub action: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddDestinationResponse {
    pub destination: WakeupDestinationRecord,
    pub challenge_token: String,
    pub challenge_url: String,
    pub host: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyDestinationRequest {
    pub action: String,
    pub destination_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyDestinationResponse {
    pub verified: bool,
    pub destination: WakeupDestinationRecord,
    pub signing_secret: String,
    pub checked_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveDestinationResponse {
    pub disabled: bool,
    pub destination: WakeupDestinationRecord,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Verdict;

    #[test]
    fn detached_wait_request_and_response_roundtrip() {
        let req = CreateDetachedWaitRequest {
            repo: "acme/widget".to_owned(),
            target: serde_json::json!({ "kind": "pr_ready", "prNumber": 42 }),
            timeout_seconds: 3600,
            client_intent_id: Some("intent-42".to_owned()),
            label: Some("pr42".to_owned()),
            destination_id: Some("dst_1".to_owned()),
        };
        let encoded = serde_json::to_value(&req).expect("serialize");
        assert_eq!(encoded["timeoutSeconds"], 3600);
        assert_eq!(encoded["clientIntentId"], "intent-42");
        assert_eq!(encoded["destinationId"], "dst_1");
        let decoded: CreateDetachedWaitRequest =
            serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, req);

        let resp = CreateDetachedWaitResponse {
            wait: DetachedWaitRecord {
                wait_id: "dw_1".to_owned(),
                owner_user_id: 7,
                key_id: "mk_1".to_owned(),
                repo: "acme/widget".to_owned(),
                target: serde_json::json!({ "kind": "pr_ready", "prNumber": 42 }),
                status: DetachedWaitStatus::Active,
                client_intent_id: Some("intent-42".to_owned()),
                label: Some("pr42".to_owned()),
                destination_id: None,
                created_at_ms: 1000,
                timeout_at_ms: 2000,
                completed_at_ms: None,
                inbox_id: None,
            },
            deduplicated: true,
            inbox_item: None,
        };
        let resp_json = serde_json::to_string(&resp).expect("serialize resp");
        let resp_back: CreateDetachedWaitResponse =
            serde_json::from_str(&resp_json).expect("deserialize resp");
        assert_eq!(resp_back, resp);
    }

    #[test]
    fn inbox_and_destination_roundtrip() {
        let item = InboxItemRecord {
            inbox_id: "inb_1".to_owned(),
            wait_id: "dw_1".to_owned(),
            owner_user_id: 7,
            key_id: "mk_1".to_owned(),
            repo: "acme/widget".to_owned(),
            client_intent_id: None,
            label: None,
            verdict: VerdictOutput::simple(Verdict::Ready, "acme/widget", "pr_ready", None),
            created_at_ms: 10,
            expires_at_ms: 20,
            lease_holder: Some("worker-1".to_owned()),
            lease_generation: 2,
            lease_expires_at_ms: Some(15),
            acked_at_ms: None,
            destination_id: Some("dst_1".to_owned()),
            delivery_status: WakeupDeliveryStatus::Pending,
            delivery_attempts: 1,
            next_delivery_at_ms: Some(18),
        };
        let json = serde_json::to_value(&item).expect("serialize item");
        assert_eq!(json["leaseGeneration"], 2);
        assert_eq!(json["deliveryStatus"], "pending");
        let decoded: InboxItemRecord = serde_json::from_value(json).expect("deserialize item");
        assert_eq!(decoded, item);

        let dest = WakeupDestinationRecord {
            destination_id: "dst_1".to_owned(),
            owner_user_id: 7,
            url: "https://hooks.example.org/wakeup".to_owned(),
            host: "hooks.example.org".to_owned(),
            label: "Primary".to_owned(),
            status: WakeupDestinationStatus::Verified,
            created_at: "2027-01-01T00:00:00.000Z".to_owned(),
            verified_at: Some("2027-01-01T00:01:00.000Z".to_owned()),
            disabled_at: None,
        };
        let dest_json = serde_json::to_string(&dest).expect("serialize dest");
        let dest_back: WakeupDestinationRecord =
            serde_json::from_str(&dest_json).expect("deserialize dest");
        assert_eq!(dest_back, dest);
    }
}
