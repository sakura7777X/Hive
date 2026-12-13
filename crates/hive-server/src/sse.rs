use crate::{
    http::Api,
    lights,
    roster::Device,
    state::App,
    ui_api::overview,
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
use futures::stream;
use hive_proto::ui::UiEvent;
use std::{convert::Infallible, time::Duration};

pub async fn events(State(app): State<App>, headers: HeaderMap) -> Api<impl IntoResponse> {
    let hash = cookie(&headers)?;
    let initial = hash.clone();
    app.tx(move |ctx| session(ctx, &initial)).await?;
    let rx = app.events.subscribe();
    let timer = tokio::time::interval(Duration::from_secs(30));
    let events = stream::unfold(
        (app, rx, hash, timer),
        |(app, mut rx, hash, mut timer)| async move {
            let event = tokio::select! {
                e=rx.recv()=>Some(e.ok()?),
                _=timer.tick()=>None,
            };
            let token = hash.clone();
            let value = app
                .tx(move |ctx| {
                    let s = session(ctx, &token)?;
                    Ok(match event {
                        Some(UiEvent::Device { device }) => {
                            let d = Device::load(ctx.db, &device.device_id)?;
                            UiEvent::Device {
                                device: lights::for_viewer(
                                    ctx.db,
                                    &d,
                                    &s.device_id,
                                    s.chain.is_some(),
                                )?,
                            }
                        }
                        Some(e) => e,
                        None => UiEvent::Summary {
                            summary: overview(ctx)?,
                        },
                    })
                })
                .await
                .ok()?;
            Some((
                Ok::<_, Infallible>(Event::default().json_data(value).ok()?),
                (app, rx, hash, timer),
            ))
        },
    );
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}
