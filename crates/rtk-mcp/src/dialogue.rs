//! PRD §17.2. Duplex MCP sessions own a bounded set of live tool calls.
//! A cancellation drops the matching response driver and its local IPC socket.
use super::{McpServer, RpcRequest, rpc_error};
use futures::{Stream, StreamExt, stream};
use serde_json::Value;
use std::{collections::VecDeque, io, pin::Pin, task::Poll};

type Input = io::Result<Result<(RpcRequest, McpServer), String>>;
const MAX_CALLS: usize = 8;

struct Call {
    id: Value,
    watch: bool,
    replies: Pin<Box<dyn Stream<Item = Value> + Send>>,
}

impl McpServer {
    pub(super) fn dialogue(
        input: impl Stream<Item = Input> + Send + 'static,
        network_lifetime: Option<std::time::Duration>,
    ) -> impl Stream<Item = io::Result<Value>> + Send {
        let mut input = Box::pin(input);
        let mut calls: VecDeque<Call> = VecDeque::new();
        let mut ended = false;
        let mut deadline = network_lifetime.map(|duration| Box::pin(tokio::time::sleep(duration)));
        stream::poll_fn(move |cx| {
            // Expiry stops admission but preserves the receipts of accepted calls.
            if deadline
                .as_mut()
                .is_some_and(|timer| timer.as_mut().poll(cx).is_ready())
            {
                ended = true;
            }
            // Bound work per poll even for a continuous sequence of notifications.
            for _ in 0..MAX_CALLS {
                if ended {
                    break;
                }
                match input.as_mut().poll_next(cx) {
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        ended = true;
                        calls.retain(|call| network_lifetime.is_none() && !call.watch);
                        break;
                    }
                    Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                    Poll::Ready(Some(Ok(Err(message)))) => {
                        return Poll::Ready(Some(Ok(super::parse_error(message))));
                    }
                    Poll::Ready(Some(Ok(Ok((request, server))))) => {
                        if request.method == "notifications/cancelled" && request.id.is_none() {
                            let cancelled = &request.params["requestId"];
                            calls.retain(|call| &call.id != cancelled);
                            continue;
                        }
                        let Some(id) = request.id.clone() else {
                            continue;
                        };
                        if calls.iter().any(|call| call.id == id) {
                            return Poll::Ready(Some(Ok(rpc_error(
                                None,
                                -32600,
                                "duplicate active request id",
                            ))));
                        }
                        if calls.len() >= MAX_CALLS {
                            return Poll::Ready(Some(Ok(rpc_error(
                                Some(id),
                                -32000,
                                "too many active requests",
                            ))));
                        }
                        let watch = request.method == "tools/call"
                            && request.params["name"]
                                .as_str()
                                .and_then(|name| rtk_api::operation_for_tool(name).ok())
                                .is_some_and(|s| s.streaming);
                        calls.push_back(Call {
                            id,
                            watch,
                            replies: Box::pin(server.messages(Ok(request))),
                        });
                    }
                }
                cx.waker().wake_by_ref();
            }
            for _ in 0..calls.len() {
                let Some(mut call) = calls.pop_front() else {
                    break;
                };
                match call.replies.poll_next_unpin(cx) {
                    Poll::Ready(Some(value)) => {
                        if value.get("method").is_some() {
                            calls.push_back(call);
                        }
                        return Poll::Ready(Some(Ok(value)));
                    }
                    Poll::Ready(None) => {}
                    Poll::Pending => calls.push_back(call),
                }
            }
            if ended && calls.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        })
    }
}
