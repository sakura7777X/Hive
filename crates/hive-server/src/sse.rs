use crate::{
    http::Api,
    inbox, lights,
    roster::Device,
    state::App,
    ui_api::{Reader, overview},
    web_auth::{cookie, session},
};
use axum::{
    extract::State,
    http::HeaderMap,
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures::{
    StreamExt,
    stream::{self, BoxStream},
};
use hive_proto::ui::UiEvent;
use std::{convert::Infallible, time::Duration};

pub async fn events(State(app): State<App>, headers: HeaderMap) -> Api<impl IntoResponse> {
    let hash = cookie(&headers)?;
    let initial = hash.clone();
    app.tx(move |ctx| session(ctx, &initial)).await?;
    let events = feed(app, Reader::Browser(hash)).map(|event| {
        Ok::<_, Infallible>(Event::default().json_data(event).expect("UI event JSON"))
    });
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

pub fn feed(app: App, reader: Reader) -> BoxStream<'static, UiEvent> {
    let rx = app.events.subscribe();
    let timer = tokio::time::interval(Duration::from_secs(30));
    stream::unfold(
        (app, rx, reader, timer),
        |(app, mut rx, reader, mut timer)| async move {
            loop {
                let event = tokio::select! {
                    e=rx.recv()=>Some(e.ok()?),
                    _=timer.tick()=>None,
                };
                let identity = reader.clone();
                let value = app
                    .tx(move |ctx| {
                        let v = identity.viewer(ctx)?;
                        Ok(Some(match event {
                            Some(UiEvent::Device { device }) => {
                                let d = Device::load(ctx.db, &device.device_id)?;
                                UiEvent::Device {
                                    device: Box::new(lights::for_viewer(ctx.db, &d, &v)?),
                                }
                            }
                            Some(UiEvent::Inbox { ref item })
                                if !inbox::visible(item, &v.device_id, v.role) =>
                            {
                                return Ok(None);
                            }
                            None | Some(UiEvent::Summary { .. }) => UiEvent::Summary {
                                summary: overview(ctx, &v)?,
                            },
                            Some(e) => e,
                        }))
                    })
                    .await
                    .ok()?;
                if let Some(event) = value {
                    return Some((event, (app, rx, reader, timer)));
                }
            }
        },
    )
    .boxed()
}
