//! The governed part of the refund desk: its tools, the refund policy and the budget.
//! Shared by the example (`main.rs`) and its test (`tests/refund_desk.rs`), so the test
//! checks the policy that ships.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use microclaw::{
    async_trait, ApprovalMode, Budget, MicroClawBuilder, Tool, ToolError, ToolGate, ToolGateCall,
    ToolGateOutcome, ToolOutput, ToolRisk,
};
use serde_json::json;

/// Refunds up to this amount run without asking anyone.
pub const AUTO_APPROVE_USD: f64 = 20.0;
/// Refunds above this amount are refused; the model is told to hand over to a person.
pub const MAX_REFUND_USD: f64 = 200.0;

/// The orders of the host application (a stand-in for its database).
#[derive(Clone, Default)]
pub struct Orders {
    inner: Arc<Mutex<HashMap<String, Order>>>,
}

/// One order.
#[derive(Clone, Debug, PartialEq)]
pub struct Order {
    /// What was bought.
    pub item: String,
    /// What was paid, in US dollars.
    pub paid_usd: f64,
    /// What has been refunded so far.
    pub refunded_usd: f64,
}

impl Orders {
    /// A store with a few orders.
    pub fn sample() -> Self {
        let orders = Self::default();
        for (id, item, paid) in [
            ("A100", "USB-C cable", 12.0),
            ("A200", "Desk lamp", 85.0),
            ("A300", "Office chair", 420.0),
        ] {
            orders.inner.lock().unwrap().insert(
                id.to_string(),
                Order {
                    item: item.to_string(),
                    paid_usd: paid,
                    refunded_usd: 0.0,
                },
            );
        }
        orders
    }

    /// One order, if it exists.
    pub fn get(&self, id: &str) -> Option<Order> {
        self.inner.lock().unwrap().get(id).cloned()
    }

    fn refund(&self, id: &str, amount: f64) -> Result<Order, String> {
        let mut orders = self.inner.lock().unwrap();
        let order = orders.get_mut(id).ok_or(format!("no order {id}"))?;
        if order.refunded_usd + amount > order.paid_usd {
            return Err(format!(
                "order {id} was paid {:.2} USD and {:.2} USD is already refunded",
                order.paid_usd, order.refunded_usd
            ));
        }
        order.refunded_usd += amount;
        Ok(order.clone())
    }
}

/// `lookup_order` (read-only) and `refund_payment` (high risk).
pub fn tools(orders: &Orders) -> Vec<Tool> {
    let lookup = {
        let orders = orders.clone();
        Tool::builder("lookup_order")
            .description("Look up an order: item, amount paid, amount already refunded.")
            .parameters(json!({
                "type": "object",
                "properties": { "order_id": { "type": "string" } },
                "required": ["order_id"],
                "additionalProperties": false
            }))
            .read_only(true)
            .handler(move |args, _ctx| {
                let orders = orders.clone();
                async move {
                    let id = args["order_id"].as_str().unwrap_or_default();
                    match orders.get(id) {
                        Some(o) => Ok(ToolOutput::text(format!(
                            "order {id}: {}, paid {:.2} USD, refunded {:.2} USD",
                            o.item, o.paid_usd, o.refunded_usd
                        ))),
                        None => Err(ToolError::new(format!("no order {id}"))),
                    }
                }
            })
    };
    let refund = {
        let orders = orders.clone();
        Tool::builder("refund_payment")
            .description("Refund part or all of an order's payment to the customer.")
            .parameters(json!({
                "type": "object",
                "properties": {
                    "order_id": { "type": "string" },
                    "amount_usd": { "type": "number", "exclusiveMinimum": 0 }
                },
                "required": ["order_id", "amount_usd"],
                "additionalProperties": false
            }))
            .risk(ToolRisk::High)
            .handler(move |args, _ctx| {
                let orders = orders.clone();
                async move {
                    let id = args["order_id"].as_str().unwrap_or_default();
                    let amount = args["amount_usd"].as_f64().unwrap_or_default();
                    let order = orders.refund(id, amount).map_err(ToolError::new)?;
                    Ok(ToolOutput::text(format!(
                        "refunded {amount:.2} USD on order {id} ({:.2} of {:.2} USD refunded)",
                        order.refunded_usd, order.paid_usd
                    )))
                }
            })
    };
    vec![lookup, refund]
}

/// The refund policy, decided by the host before the tool runs: small refunds go through,
/// large ones are refused, everything between waits for a person.
pub struct RefundPolicy;

#[async_trait]
impl ToolGate for RefundPolicy {
    async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome {
        if call.tool != "refund_payment" {
            return ToolGateOutcome::allow();
        }
        let amount = call.input["amount_usd"].as_f64().unwrap_or(f64::MAX);
        if amount > MAX_REFUND_USD {
            ToolGateOutcome::deny(format!(
                "refunds above {MAX_REFUND_USD:.0} USD need a human agent; tell the customer \
                 their case is handed over"
            ))
        } else if amount <= AUTO_APPROVE_USD {
            ToolGateOutcome::approve()
        } else {
            // A high-risk tool asks anyway; the reason is shown with the request.
            ToolGateOutcome::ask(format!("refund of {amount:.2} USD"))
        }
    }
}

/// Limits for the desk: one conversation turn, one customer per day, everyone per day.
pub fn budget() -> Budget {
    Budget::new()
        .per_run_tokens(60_000)
        .per_session_daily_tokens(300_000)
        .daily_cost_usd(10.0)
}

/// Everything above on a builder: tools, policy, approvals and budget.
pub fn governed(builder: MicroClawBuilder, orders: &Orders) -> MicroClawBuilder {
    builder
        .tools(tools(orders))
        .tool_gate(Arc::new(RefundPolicy))
        .approvals(ApprovalMode::HighRisk)
        // The desk needs its two tools and nothing that touches the machine.
        .allow_tools(["lookup_order", "refund_payment"])
        .budget(budget())
}
