#include "config.h"

#include <cstring>
#include <vips/vips.h>

#ifdef __GNUC__
#define PACK(...) __VA_ARGS__ __attribute__((__packed__))
#elif defined(_MSC_VER)
#define PACK(...) __pragma(pack(push, 1)) __VA_ARGS__ __pragma(pack(pop))
#else
#define PACK(...) __VA_ARGS__
#endif

PACK(struct sink_screen_opt {
	guint8 tile_width;
	guint8 tile_height;
	guint16 max_tiles;
	gint8 priority;

	/* bit 0: enable notify callback
	 * bit 1: attach mask
	 * bit 2: evaluate output a second time
	 * bit 3: evaluate mask (if attached)
	 */
	guint8 flags;
});
static_assert(sizeof(sink_screen_opt) == 6,
	"sink_screen_opt must be 6 bytes");

#define MAX_DIM 100
#define MAX_TILES 4096

static void
render_done(VipsImage *image, VipsSemaphore *semaphore)
{
	vips_semaphore_up(semaphore);
}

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

	VipsImage *image, *out;
	VipsSemaphore semaphore;
	VipsImage *mask = nullptr;
	sink_screen_opt opt = {};
	double d;

	if (size < sizeof(sink_screen_opt))
		return 0;

	/* The tail of `data` is treated as sink_screen configuration
	 */
	size -= sizeof(sink_screen_opt);
	memcpy(&opt, data + size, sizeof(sink_screen_opt));

	/* Remainder of input is the image
	 */
	if (!(image = vips_image_new_from_buffer(data, size, "", nullptr)))
		return 0;

	if (image->Xsize > MAX_DIM ||
		image->Ysize > MAX_DIM ||
		image->Bands > 4) {
		g_object_unref(image);
		return 0;
	}

	int tile_width = opt.tile_width + 1;
	int tile_height = opt.tile_height + 1;
	int max_tiles = opt.max_tiles
		? VIPS_MIN(GUINT16_FROM_LE(opt.max_tiles), MAX_TILES)
		: -1;
	int priority = opt.priority;
	int flags = opt.flags;

	out = vips_image_new();
	if (flags & 1) {
		vips_semaphore_init(&semaphore, 0, const_cast<char *>("done"));

		g_signal_connect(image, "postclose",
			G_CALLBACK(render_done), &semaphore);
	}

	if (flags & 2)
		mask = vips_image_new();

	if (!vips_sink_screen(image, out, mask,
			tile_width, tile_height, max_tiles, priority,
			(flags & 1) ? notify : nullptr, nullptr)) {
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

	if (flags & 1) {
		vips_semaphore_down(&semaphore);
		vips_semaphore_destroy(&semaphore);
	}

	return 0;
}
