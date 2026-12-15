/** A picture from the user's disk → a small square for a device card. Nothing leaves the page. */

const SIDE = 192;
/** hive-proto `AVATAR_MAX`, with room for the data URL's own overhead. */
const MAX_CHARS = 90 * 1024;

/** The middle square of the picture as a data URL the desk accepts (WebP, else PNG). */
export async function squareAvatar(file: Blob): Promise<string> {
  let image: ImageBitmap;
  try {
    image = await createImageBitmap(file, { imageOrientation: "from-image" });
  } catch {
    throw new Error("这个文件不是能显示的图片，请换一张 PNG、JPG 或 WebP。");
  }
  const side = Math.min(image.width, image.height);
  for (const size of [SIDE, 128, 96]) {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = size;
    const ctx = canvas.getContext("2d")!;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(image, (image.width - side) / 2, (image.height - side) / 2, side, side, 0, 0, size, size);
    // Safari answers "image/webp" with a PNG; the desk takes both.
    const url = canvas.toDataURL("image/webp", 0.86);
    if (url.length <= MAX_CHARS) {
      image.close();
      return url;
    }
  }
  image.close();
  throw new Error("这张图片压不小，请换一张简单点的。");
}
