import { element, chrome } from "./dom.mjs";

export function renderMedia(box, w, host) {
  const p = w.props,
    figure = element("figure");
  box.append(figure);
  const message = chrome("p", "Loading media…", "field-description");
  figure.append(message);
  const unavailable = () => {
    const alt = element("span", p.alt);
    alt.lang = box.closest("[lang]")?.lang || "en";
    message.replaceChildren("Media unavailable. ", alt);
    message.hidden = false;
  };
  let disposed = false;
  Promise.resolve()
    .then(() => host.asset?.(p.asset_id))
    .then((reference) => {
      if (disposed) return;
      const origin = new URL(host.assetOrigin),
        url = new URL(
          typeof reference === "string" ? reference : reference?.url,
        );
      if (
        origin.protocol !== "https:" ||
        origin.username ||
        origin.password ||
        origin.origin === location.origin ||
        origin.pathname !== "/" ||
        origin.search ||
        origin.hash ||
        url.origin !== origin.origin ||
        url.username ||
        url.password
      )
        throw Error("asset_origin");
      const media = element(w.type === "image" ? "img" : "video");
      media.referrerPolicy = "no-referrer";
      media.src = url.href;
      if (w.type === "image") {
        media.alt = p.alt;
        media.loading = "lazy";
        media.decoding = "async";
      } else {
        media.controls = true;
        media.preload = "metadata";
        media.setAttribute("aria-label", p.alt);
        media.append(element("p", p.alt));
      }
      media.onerror = () => {
        unavailable();
      };
      media.onload = () => {
        message.hidden = true;
      };
      media.onloadedmetadata = () => {
        message.hidden = true;
      };
      message.hidden = true;
      figure.append(media);
      if (p.caption) figure.append(element("figcaption", p.caption));
    })
    .catch(() => {
      if (!disposed) unavailable();
    });
  return () => {
    disposed = true;
    for (const video of figure.querySelectorAll("video")) {
      video.pause();
      video.removeAttribute("src");
      video.load();
    }
  };
}
