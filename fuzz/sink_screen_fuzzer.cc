/* Fuzz the vips_sink_screen() API, which is not a VipsOperation.
 *
 * Input format:
 *   Byte 0:      tile width - 1 (1..256)
 *   Byte 1:      tile height - 1 (1..256)
 *   Bytes 2..3:  max tiles (u16 LE; 0: unlimited, otherwise capped at 4096)
 *   Byte 4:      priority (signed 8-bit)
 *   Byte 5:      flags:
 *                  bit 0: enable notify callback
 *                  bit 1: attach mask
 *                  bit 2: evaluate output a second time
 *                  bit 3: evaluate mask (if attached)
 *   Remaining:   encoded image data (images limited to 100x100 and 4 bands)
 */

#include "config.h"

#include <vips/vips.h>

#define MAX_DIM 100
#define MAX_TILES 4096

static void
notify(VipsImage *image, VipsRect *rect, void *a)
{
}

extern "C" int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	if (VIPS_INIT(*argv[0]))
		return -1;

	vips_concurrency_set(1);
	vips_cache_set_max(0);

	return 0;
}

struct VipsErrorClear {
	~VipsErrorClear()
	{
		vips_error_clear();
	}
};

extern "C" int
LLVMFuzzerTestOneInput(const guint8 *data, size_t size)
{
	VipsErrorClear error_clear;

	VipsImage *image;
	VipsImage *out;
	VipsImage *mask = nullptr;

	if (size <= 6)
		return 0;

	size_t input_len = size - 6;
	guint8 *input_copy = static_cast<guint8 *>(malloc(input_len));
	if (!input_copy)
		return 0;

	memcpy(input_copy, data + 6, input_len);

	if (!(image = vips_image_new_from_buffer(
		input_copy, input_len, "", nullptr))) {
		free(input_copy);
		return 0;
	}

	g_signal_connect(image, "postclose",
		G_CALLBACK(vips_image_free_buffer), input_copy);

	if (image->Xsize > MAX_DIM ||
		image->Ysize > MAX_DIM ||
		image->Bands > 4) {
		g_object_unref(image);
		return 0;
	}

	int tile_width = data[0] + 1;
	int tile_height = data[1] + 1;
	int max_tiles = data[2] | (data[3] << 8);
	max_tiles = max_tiles ? VIPS_MIN(max_tiles, MAX_TILES) : -1;
	int priority = data[4];
	if (priority >= 128)
		priority -= 256;
	int flags = data[5];

	out = vips_image_new();
	if (flags & 2)
		mask = vips_image_new();

	if (!vips_sink_screen(image, out, mask,
			tile_width, tile_height, max_tiles, priority,
			(flags & 1) ? notify : nullptr, nullptr)) {
		double d;

		vips_min(out, &d, nullptr);

		if (flags & 4)
			vips_min(out, &d, nullptr);

		if (mask && (flags & 8)) {
			VipsImage *mask_copy = vips_image_copy_memory(mask);
			if (mask_copy)
				g_object_unref(mask_copy);
		}
	}

	if (mask)
		g_object_unref(mask);
	g_object_unref(out);
	g_object_unref(image);

	return 0;
}
