# vim: set fileencoding=utf-8 :
import filecmp
from functools import reduce

import os
import pytest
import tempfile
import shutil

import pyvips
from helpers import *


class TestConversion:
    tempdir = None

    # run a function on an image,
    # 50,50 and 10,10 should have different values on the test image
    # don't loop over band elements
    def run_image_pixels(self, message, im, fn):
        run_cmp(message, im, 50, 50, fn)
        run_cmp(message, im, 10, 10, fn)

    # run a function on a pair of images
    # 50,50 and 10,10 should have different values on the test image
    # don't loop over band elements
    def run_image_pixels2(self, message, left, right, fn):
        run_cmp2(message, left, right, 50, 50, fn)
        run_cmp2(message, left, right, 10, 10, fn)

    def run_unary(self, images, fn, fmt=all_formats):
        [self.run_image_pixels(fn.__name__ + (' %s' % y), x.cast(y), fn)
         for x in images for y in fmt]

    def run_binary(self, images, fn, fmt=all_formats):
        [self.run_image_pixels2(fn.__name__ + (' %s %s' % (y, z)),
                                x.cast(y), x.cast(z), fn)
         for x in images for y in fmt for z in fmt]

    @classmethod
    def setup_class(cls):
        cls.tempdir = tempfile.mkdtemp()
        im = pyvips.Image.mask_ideal(100, 100, 0.5,
                                     reject=True, optical=True)
        cls.colour = (im * [1, 2, 3] + [2, 3, 4]).copy(interpretation="srgb")
        cls.mono = cls.colour[1].copy(interpretation="b-w")
        cls.all_images = [cls.mono, cls.colour]
        cls.image = pyvips.Image.jpegload(JPEG_FILE)

    @classmethod
    def teardown_class(cls):
        shutil.rmtree(cls.tempdir, ignore_errors=True)
        cls.colour = None
        cls.mono = None
        cls.image = None
        cls.all_images = None

    def test_cast(self):
        # casting negative pixels to an unsigned format should clip to zero
        for signed in signed_formats:
            im = (pyvips.Image.black(1, 1) - 10).cast(signed)
            for unsigned in unsigned_formats:
                im2 = im.cast(unsigned)
                assert im2.avg() == 0

        # casting down clips to max of end format
        for start in ["uint", "int"]:
            for end in ["uchar", "char"]:
                im = (pyvips.Image.black(1, 1) + max_value[start]).cast(start)
                assert im.avg() == max_value[start]
                im2 = im.cast(end)
                assert im2.avg() == max_value[end]

        # casting up keeps max of start format
        for start in ["uchar", "char"]:
            for end in ["uint", "int"]:
                im = (pyvips.Image.black(1, 1) + max_value[start]).cast(start)
                assert im.avg() == max_value[start]
                im2 = im.cast(end)
                assert im2.avg() == max_value[start]

    def test_band_and(self):
        def band_and(x):
            if isinstance(x, pyvips.Image):
                return x.bandand()
            else:
                return [reduce(lambda a, b: int(a) & int(b), x)]

        self.run_unary(self.all_images, band_and, fmt=int_formats)

    def test_band_or(self):
        def band_or(x):
            if isinstance(x, pyvips.Image):
                return x.bandor()
            else:
                return [reduce(lambda a, b: int(a) | int(b), x)]

        self.run_unary(self.all_images, band_or, fmt=int_formats)

    def test_band_eor(self):
        def band_eor(x):
            if isinstance(x, pyvips.Image):
                return x.bandeor()
            else:
                return [reduce(lambda a, b: int(a) ^ int(b), x)]

        self.run_unary(self.all_images, band_eor, fmt=int_formats)

    def test_bandjoin(self):
        def bandjoin(x, y):
            if isinstance(x, pyvips.Image) and isinstance(y, pyvips.Image):
                return x.bandjoin(y)
            else:
                return x + y

        self.run_binary(self.all_images, bandjoin)

    def test_bandjoin_const(self):
        x = self.colour.bandjoin(1)
        assert x.bands == 4
        assert x[3].avg() == 1

        x = self.colour.bandjoin([1, 2])
        assert x.bands == 5
        assert x[3].avg() == 1
        assert x[4].avg() == 2

    def test_addalpha(self):
        x = self.colour.addalpha()
        assert x.bands == 4
        assert x[3].avg() == 255  # self.colour is srgb

    def test_bandmean(self):
        def bandmean(x):
            if isinstance(x, pyvips.Image):
                return x.bandmean()
            else:
                return [sum(x) // len(x)]

        self.run_unary(self.all_images, bandmean, fmt=noncomplex_formats)

    def test_bandrank(self):
        def median(x, y):
            joined = [[a, b] for a, b in zip(x, y)]
            # .sort() isn't a function, so we have to run this as a separate
            # pass
            [z.sort() for z in joined]
            return [z[len(z) // 2] for z in joined]

        def bandrank(x, y):
            if isinstance(x, pyvips.Image) and isinstance(y, pyvips.Image):
                return x.bandrank([y])
            else:
                return median(x, y)

        self.run_binary(self.all_images, bandrank, fmt=noncomplex_formats)

        # we can mix images and constants, and set the index arg
        a = self.mono.bandrank([2], index=0)
        b = (self.mono < 2).ifthenelse(self.mono, 2)
        assert (a - b).abs().min() == 0

    def test_copy(self):
        x = self.colour.copy(interpretation=pyvips.Interpretation.LAB)
        assert x.interpretation == pyvips.Interpretation.LAB
        x = self.colour.copy(xres=42)
        assert x.xres == 42
        x = self.colour.copy(yres=42)
        assert x.yres == 42
        x = self.colour.copy(xoffset=42)
        assert x.xoffset == 42
        x = self.colour.copy(yoffset=42)
        assert x.yoffset == 42
        x = self.colour.copy(coding=pyvips.Coding.NONE)
        assert x.coding == pyvips.Coding.NONE

    def test_bandfold(self):
        x = self.mono.bandfold()
        assert x.width == 1
        assert x.bands == self.mono.width

        y = x.bandunfold()
        assert y.width == self.mono.width
        assert y.bands == 1
        assert x.avg() == y.avg()

        x = self.mono.bandfold(factor=2)
        assert x.width == self.mono.width / 2
        assert x.bands == 2

        y = x.bandunfold(factor=2)
        assert y.width == self.mono.width
        assert y.bands == 1
        assert x.avg() == y.avg()

    def test_byteswap(self):
        x = self.mono.cast("ushort")
        y = x.byteswap().byteswap()
        assert x.width == y.width
        assert x.height == y.height
        assert x.bands == y.bands
        assert x.avg() == y.avg()

    def test_embed(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            im = test.embed(20, 20,
                            self.colour.width + 40,
                            self.colour.height + 40)
            pixel = im(10, 10)
            assert_almost_equal_objects(pixel, [0, 0, 0])
            pixel = im(30, 30)
            assert_almost_equal_objects(pixel, [2, 3, 4])
            pixel = im(im.width - 10, im.height - 10)
            assert_almost_equal_objects(pixel, [0, 0, 0])

            im = test.embed(20, 20,
                            self.colour.width + 40,
                            self.colour.height + 40,
                            extend=pyvips.Extend.COPY)
            pixel = im(10, 10)
            assert_almost_equal_objects(pixel, [2, 3, 4])
            pixel = im(im.width - 10, im.height - 10)
            assert_almost_equal_objects(pixel, [2, 3, 4])

            im = test.embed(20, 20,
                            self.colour.width + 40,
                            self.colour.height + 40,
                            extend=pyvips.Extend.BACKGROUND,
                            background=[7, 8, 9])
            pixel = im(10, 10)
            assert_almost_equal_objects(pixel, [7, 8, 9])
            pixel = im(im.width - 10, im.height - 10)
            assert_almost_equal_objects(pixel, [7, 8, 9])

            im = test.embed(20, 20,
                            self.colour.width + 40,
                            self.colour.height + 40,
                            extend=pyvips.Extend.WHITE)
            pixel = im(10, 10)
            # uses 255 in all bytes of ints, 255.0 for float
            pixel = [int(x) & 0xff for x in pixel]
            assert_almost_equal_objects(pixel, [255, 255, 255])
            pixel = im(im.width - 10, im.height - 10)
            pixel = [int(x) & 0xff for x in pixel]
            assert_almost_equal_objects(pixel, [255, 255, 255])

    def test_gravity(self):
        im = pyvips.Image.black(1, 1) + 255

        positions = [
            ['centre', 1, 1],
            ['north', 1, 0],
            ['south', 1, 2],
            ['east', 2, 1],
            ['west', 0, 1],
            ['north-east', 2, 0],
            ['south-east', 2, 2],
            ['south-west', 0, 2],
            ['north-west', 0, 0]
        ]

        for direction, x, y in positions:
            im2 = im.gravity(direction, 3, 3)
            assert_almost_equal_objects(im2(x, y), [255])
            assert_almost_equal_objects(im2.avg(), 255.0 / 9.0)

    def test_extract(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            pixel = test(30, 30)
            assert_almost_equal_objects(pixel, [2, 3, 4])

            sub = test.extract_area(25, 25, 10, 10)

            pixel = sub(5, 5)
            assert_almost_equal_objects(pixel, [2, 3, 4])

            sub = test.extract_band(1, n=2)

            pixel = sub(30, 30)
            assert_almost_equal_objects(pixel, [3, 4])

    def test_slice(self):
        test = self.colour
        bands = [x.avg() for x in test]

        x = test[0].avg()
        assert x == bands[0]

        x = test[-1].avg()
        assert_almost_equal_objects(x, bands[2])

        x = [i.avg() for i in test[1:3]]
        assert_almost_equal_objects(x, bands[1:3])

        x = [i.avg() for i in test[1:-1]]
        assert_almost_equal_objects(x, bands[1:-1])

        x = [i.avg() for i in test[:2]]
        assert_almost_equal_objects(x, bands[:2])

        x = [i.avg() for i in test[1:]]
        assert_almost_equal_objects(x, bands[1:])

        x = [i.avg() for i in test[-1]]
        assert_almost_equal_objects(x, bands[-1])

    def test_crop(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            pixel = test(30, 30)
            assert_almost_equal_objects(pixel, [2, 3, 4])

            sub = test.crop(25, 25, 10, 10)

            pixel = sub(5, 5)
            assert_almost_equal_objects(pixel, [2, 3, 4])

    def test_smartcrop(self):
        test = self.image.smartcrop(100, 100)
        assert test.width == 100
        assert test.height == 100

    def test_smartcrop_attention(self):
        test, opts = self.image.smartcrop(
            100, 100,
            interesting=pyvips.enums.Interesting.ATTENTION,
            attention_x=True, attention_y=True)
        assert test.width == 100
        assert test.height == 100

        assert opts["attention_x"] == 199
        assert opts["attention_y"] == 234

    def test_smartcrop_rgba(self):
        rgba = pyvips.Image.new_from_file(RGBA_FILE)
        test, opts = rgba.smartcrop(
            80, 60,
            attention_x=True, attention_y=True)
        assert test.width == 80
        assert test.height == 60
        assert opts["attention_x"] == 20
        assert opts["attention_y"] == 124

    def test_smartcrop_rgba_premultiplied(self):
        rgba = pyvips.Image.new_from_file(RGBA_FILE)
        test, opts = rgba.premultiply().smartcrop(
            80, 60,
            premultiplied=True,
            attention_x=True, attention_y=True)
        assert test.width == 80
        assert test.height == 60
        assert opts["attention_x"] == 20
        assert opts["attention_y"] == 124

    def test_falsecolour(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            im = test.falsecolour()

            assert im.width == test.width
            assert im.height == test.height
            assert im.bands == 3

            pixel = im(30, 30)
            assert_almost_equal_objects(pixel, [20, 0, 41])

    def test_flatten(self):
        for fmt in unsigned_formats + [pyvips.BandFormat.SHORT,
                                       pyvips.BandFormat.INT] + float_formats:
            mx = 255
            alpha = mx / 2.0
            nalpha = mx - alpha
            test = self.colour.bandjoin(alpha).cast(fmt)
            pixel = test(30, 30)

            predict = [int(x) * alpha / mx for x in pixel[:-1]]

            im = test.flatten()

            assert im.bands == 3
            pixel = im(30, 30)
            for x, y in zip(pixel, predict):
                # we use float arithetic for int and uint, so the rounding
                # differs ... don't require huge accuracy
                assert abs(x - y) < 2

            im = test.flatten(background=[100, 100, 100])

            pixel = test(30, 30)
            predict = [int(x) * alpha / mx + (100 * nalpha) / mx
                       for x in pixel[:-1]]

            assert im.bands == 3
            pixel = im(30, 30)
            for x, y in zip(pixel, predict):
                assert abs(x - y) < 2

        # if the image has max_alpha less than the numeric range of the
        # format, we can get out of range values ... check they are clipped
        # correctly
        rgba = pyvips.Image.new_from_file(RGBA_FILE)

        im = rgba * 256
        im = im.cast("ushort")
        im = im.flatten()

        im2 = rgba * 256
        im2 = im2.flatten()
        im2 = im2.cast("ushort")

        assert(abs(im - im2).max() == 0)

    def test_premultiply(self):
        for fmt in unsigned_formats + [pyvips.BandFormat.SHORT,
                                       pyvips.BandFormat.INT] + float_formats:
            mx = 255
            alpha = mx / 2.0
            test = self.colour.bandjoin(alpha).cast(fmt)
            pixel = test(30, 30)

            predict = [int(x) * alpha / mx for x in pixel[:-1]] + [alpha]

            im = test.premultiply()

            assert im.bands == test.bands
            pixel = im(30, 30)
            for x, y in zip(pixel, predict):
                # we use float arithetic for int and uint, so the rounding
                # differs ... don't require huge accuracy
                assert abs(x - y) < 2

    def test_composite(self):
        # 50% transparent image
        overlay = self.colour.bandjoin(128)
        base = self.colour + 100
        comp = base.composite(overlay, "over")

        assert_almost_equal_objects(comp(0, 0), [51.8, 52.8, 53.8, 255],
                                    threshold=0.1)

    def test_composite_rejects_complex(self):
        overlay = pyvips.Image.black(1, 1).cast(pyvips.BandFormat.COMPLEX)
        with pytest.raises(pyvips.Error, match="image must be non-complex"):
            self.mono.composite(overlay, "over")
        overlay = pyvips.Image.black(1, 1).cast(pyvips.BandFormat.DPCOMPLEX)
        with pytest.raises(pyvips.Error, match="image must be non-complex"):
            self.mono.composite(overlay, "over")

    def _blend_separable(self, mode, cs, cb):
        if mode == "multiply":
            return cs * cb
        if mode == "screen":
            return cs + cb - cs * cb
        if mode == "overlay":
            return self._blend_separable("hard-light", cb, cs)
        if mode == "darken":
            return min(cs, cb)
        if mode == "lighten":
            return max(cs, cb)
        if mode == "colour-dodge":
            if cb <= 0:
                return 0
            return min(1, cb / (1 - cs)) if cs < 1 else 1
        if mode == "colour-burn":
            if cb >= 1:
                return 1
            return 1 - min(1, (1 - cb) / cs) if cs > 0 else 0
        if mode == "hard-light":
            return 2 * cs * cb if cs <= 0.5 else 1 - 2 * (1 - cs) * (1 - cb)
        if mode == "soft-light":
            if cs <= 0.5:
                return cb - (1 - 2 * cs) * cb * (1 - cb)
            d = ((16 * cb - 12) * cb + 4) * cb if cb <= 0.25 else cb ** 0.5
            return cb + (2 * cs - 1) * (d - cb)
        if mode == "difference":
            return abs(cb - cs)
        if mode == "exclusion":
            return cs + cb - 2 * cs * cb
        raise ValueError("unknown mode")

    def _expected_separable(self, base, over, mode):
        cb = [c / 255.0 for c in base[:3]]
        cs = [c / 255.0 for c in over[:3]]
        aB = base[3] / 255.0
        aA = over[3] / 255.0
        aR = aA + aB * (1 - aA)
        out = [(1 - aB) * aA * cs[i] + (1 - aA) * aB * cb[i] +
               aA * aB * self._blend_separable(mode, cs[i], cb[i])
               for i in range(3)]

        return [255 * v / aR for v in out] + [255 * aR]

    def _composite_pixel(self, base, over, mode, fmt):
        def pixel(c):
            return (pyvips.Image.black(1, 1, bands=3) + c[:3]) \
                .bandjoin(c[3]).copy(interpretation="srgb").cast(fmt)

        return pixel(base).composite(pixel(over), mode)(0, 0)

    def test_composite_separable(self):
        modes = ["multiply", "screen", "overlay", "darken", "lighten",
                 "colour-dodge", "colour-burn", "hard-light", "soft-light",
                 "difference", "exclusion"]
        pairs = [
            ([64, 128, 192, 255], [200, 30, 80, 128]),
            ([64, 128, 192, 200], [200, 30, 80, 160]),
            ([255, 0, 0, 255], [255, 0, 0, 128]),
        ]

        # float takes the vector path, double the scalar one
        for fmt in ["float", "double"]:
            for base, over in pairs:
                for mode in modes:
                    assert_almost_equal_objects(
                        self._composite_pixel(base, over, mode, fmt),
                        self._expected_separable(base, over, mode),
                        threshold=0.1)

    def test_composite_dodge_burn_limits(self):
        black = [0, 0, 0, 255]
        white = [255, 255, 255, 255]

        for fmt in ["float", "double"]:
            assert_almost_equal_objects(
                self._composite_pixel(black, white, "colour-dodge", fmt),
                black, threshold=0.1)
            assert_almost_equal_objects(
                self._composite_pixel(white, black, "colour-burn", fmt),
                white, threshold=0.1)

    def _lum(self, c):
        return 0.3 * c[0] + 0.59 * c[1] + 0.11 * c[2]

    def _sat(self, c):
        return max(c) - min(c)

    def _clip_color(self, c):
        l = self._lum(c)
        n = min(c)
        x = max(c)

        if n < 0:
            t = l - n
            for i in range(3):
                c[i] = l + (c[i] - l) * l / t if t > 0 else 0

        if x > 1:
            t = x - l
            for i in range(3):
                c[i] = l + (c[i] - l) * (1 - l) / t if t > 0 else 1

    def _set_lum(self, c, l):
        d = l - self._lum(c)
        for i in range(3):
            c[i] += d
        self._clip_color(c)

    def _set_sat(self, c, s):
        n = min(c)
        x = max(c)
        if x > n:
            for i in range(3):
                if c[i] == x:
                    c[i] = s
                elif c[i] == n:
                    c[i] = 0
                else:
                    c[i] = (c[i] - n) * s / (x - n)
        else:
            c[0] = 0
            c[1] = 0
            c[2] = 0

    def _unpremultiply(self, c, a):
        if a > 0:
            return [c[i] / a for i in range(3)]
        return [0, 0, 0]

    def _expected_non_separable(self, base_rgb, base_a, over_rgb, over_a, mode):
        max_band = 255.0
        B = [c / max_band for c in base_rgb] + [base_a / max_band]
        A = [c / max_band for c in over_rgb] + [over_a / max_band]
        aA = A[3]
        aB = B[3]

        A = [A[i] * aA for i in range(3)] + [aA]
        B = [B[i] * aB for i in range(3)] + [aB]

        As = self._unpremultiply(A, aA)
        Bb = self._unpremultiply(B, aB)

        if mode == "hue":
            f = As[:]
            self._set_sat(f, self._sat(Bb))
            self._set_lum(f, self._lum(Bb))
        elif mode == "saturation":
            f = Bb[:]
            self._set_sat(f, self._sat(As))
            self._set_lum(f, self._lum(Bb))
        elif mode == "colour":
            f = As[:]
            self._set_lum(f, self._lum(Bb))
        elif mode == "luminosity":
            f = Bb[:]
            self._set_lum(f, self._lum(As))
        else:
            raise ValueError("unknown mode")

        aR = aA + aB * (1 - aA)
        t1 = 1 - aB
        t2 = 1 - aA
        t3 = aA * aB
        out = [t1 * A[i] + t2 * B[i] + t3 * f[i] for i in range(3)]

        if aR == 0:
            out = [0, 0, 0]
        else:
            out = [v / aR for v in out]

        return [v * max_band for v in out] + [aR * max_band]

    def test_composite_non_separable(self):
        base_rgb = [64.0, 128.0, 192.0]
        base_a = 200.0
        over_rgb = [200.0, 30.0, 80.0]
        over_a = 160.0

        base = (pyvips.Image.black(1, 1, bands=3) + base_rgb) \
            .bandjoin(base_a).copy(interpretation="srgb").cast("float")
        overlay = (pyvips.Image.black(1, 1, bands=3) + over_rgb) \
            .bandjoin(over_a).copy(interpretation="srgb").cast("float")

        for mode in ["hue", "saturation", "colour", "luminosity"]:
            comp = base.composite(overlay, mode)
            expected = self._expected_non_separable(
                base_rgb, base_a, over_rgb, over_a, mode)
            assert_almost_equal_objects(comp(0, 0), expected, threshold=0.6)

    def test_composite_non_separable_grey(self):
        for ushort, interpretation, mx in [(False, "srgb", 255),
                                           (True, "rgb16", 65535)]:
            ramp = pyvips.Image.identity(ushort=ushort)
            grey = ramp.bandjoin([ramp] * 2).bandjoin(mx) \
                .copy(interpretation=interpretation)

            for alpha in [0, mx // 2]:
                black = pyvips.Image.black(ramp.width, 1, bands=3) \
                    .cast(ramp.format) \
                    .bandjoin(alpha) \
                    .copy(interpretation=interpretation)

                luminosity = grey.composite(black, "luminosity")
                over = grey.composite(black, "over")
                assert (luminosity - over).abs().max() < 2

                colour = black.composite(grey, "colour")
                expected = grey[0:3] * (1 - alpha / mx)
                assert (colour[0:3] - expected).abs().max() < 2

    def test_composite_transparent_over(self):
        # a fully transparent overlay must leave non-transparent integer pixels unchanged
        xy = pyvips.Image.xyz(256, 255)
        colour = xy[0]      # 0..255
        alpha = xy[1] + 1   # 1..255

        def transparent_like(im):
            return (pyvips.Image.black(im.width, im.height, bands=im.bands)
                    .cast(im.format)
                    .copy(interpretation=im.interpretation))

        # 1 colour band exercises the scalar path (vips_combine_pixels);
        # 3 colour bands exercise the vector path (vips_combine_pixels3).
        # ushort is sampled across 0..65535 in steps of 257 (65535 // 255).
        cases = [
            ("uchar", "b-w", 1),
            ("uchar", "srgb", 3),
            ("ushort", "grey16", 1),
            ("ushort", "rgb16", 3),
        ]
        for fmt, interpretation, colour_bands in cases:
            scale = max_value[fmt] // 255
            c = colour * scale
            a = alpha * scale
            bands = [c] * colour_bands + [a]
            base = (bands[0]
                    .bandjoin(bands[1:])
                    .cast(fmt)
                    .copy(interpretation=interpretation))

            result = base.composite(transparent_like(base), "over")
            assert result.format == fmt
            assert (result - base).abs().max() == 0, f"{fmt} {interpretation}"

        # signed integers must round to nearest for negative values too
        signed_base = ((colour - 128)
                       .bandjoin(alpha)
                       .cast("short")
                       .copy(interpretation="b-w"))
        signed_result = signed_base.composite(transparent_like(signed_base),
                                              "over")
        assert signed_result.format == "short"
        assert (signed_result - signed_base).abs().max() == 0

        # floating-point output must stay unrounded on scalar and vector paths
        for interpretation, colour_bands in [("b-w", 1), ("srgb", 3)]:
            base = ((pyvips.Image.black(1, 1, bands=colour_bands) + 12.3)
                    .bandjoin(128.0)
                    .cast("float")
                    .copy(interpretation=interpretation))

            result = base.composite(transparent_like(base), "over")
            assert result.format == "float"
            expected = [12.3] * colour_bands + [128.0]
            assert_almost_equal_objects(result(0, 0), expected, threshold=0.01,
                                        msg=f"float {interpretation}")

    def test_unpremultiply(self):
        for fmt in unsigned_formats + [pyvips.BandFormat.SHORT,
                                       pyvips.BandFormat.INT] + float_formats:
            mx = 255
            alpha = mx / 2.0
            test = self.colour.bandjoin(alpha).cast(fmt)
            pixel = test(30, 30)

            predict = [int(x) / (alpha / mx) for x in pixel[:-1]] + [alpha]

            im = test.unpremultiply()

            assert im.bands == test.bands
            pixel = im(30, 30)
            for x, y in zip(pixel, predict):
                # we use float arithetic for int and uint, so the rounding
                # differs ... don't require huge accuracy
                assert abs(x - y) < 2

        # https://github.com/libvips/libvips/issues/5182
        # unpremultiply values above UCHAR_MAX must be clipped
        im = (pyvips.Image.black(1, 1, bands=2) + [20, 10]).cast("uchar")
        unpremultiplied = im.unpremultiply(uchar=True)
        assert unpremultiplied(0, 0) == [255, 10]

        im = (pyvips.Image.black(1, 1, bands=4) + [30, 20, 10, 128]).cast("float")
        unpremultiplied = im.unpremultiply(uchar=True)
        assert unpremultiplied.format == "float"
        assert_almost_equal_objects(
            unpremultiplied(0, 0),
            [
                30 * 255 / 128,
                20 * 255 / 128,
                10 * 255 / 128,
                128
            ]
        )

    def test_flip(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            result = test.fliphor()
            result = result.flipver()
            result = result.fliphor()
            result = result.flipver()

            diff = (test - result).abs().max()

            assert diff == 0

    def test_gamma(self):
        exponent = 2.2
        for fmt in noncomplex_formats:
            mx = max_value[fmt]
            test = (self.colour + mx / 2.0).cast(fmt)

            norm = mx ** exponent / mx
            result = test.gamma()
            before = test(30, 30)
            after = result(30, 30)
            predict = [x ** exponent / norm for x in before]
            for a, b in zip(after, predict):
                # ie. less than 1% error, rounding on 7-bit images
                # means this is all we can expect
                assert abs(a - b) < mx / 100.0

        exponent = 1.2
        for fmt in noncomplex_formats:
            mx = max_value[fmt]
            test = (self.colour + mx / 2.0).cast(fmt)

            norm = mx ** exponent / mx
            result = test.gamma(exponent=1.0 / 1.2)
            before = test(30, 30)
            after = result(30, 30)
            predict = [x ** exponent / norm for x in before]
            for a, b in zip(after, predict):
                # ie. less than 1% error, rounding on 7-bit images
                # means this is all we can expect
                assert abs(a - b) < mx / 100.0

    def test_grid(self):
        test = self.colour.replicate(1, 12)
        assert test.width == self.colour.width
        assert test.height == self.colour.height * 12

        for fmt in all_formats:
            im = test.cast(fmt)
            result = im.grid(test.width, 3, 4)
            assert result.width == self.colour.width * 3
            assert result.height == self.colour.height * 4

            before = im(10, 10)
            after = result(10 + test.width * 2, 10 + test.width * 2)
            assert_almost_equal_objects(before, after)

            before = im(50, 50)
            after = result(50 + test.width * 2, 50 + test.width * 2)
            assert_almost_equal_objects(before, after)

    def test_ifthenelse(self):
        test = self.mono > 3
        for x in all_formats:
            for y in all_formats:
                t = (self.colour + 10).cast(x)
                e = self.colour.cast(y)
                r = test.ifthenelse(t, e)

                assert r.width == self.colour.width
                assert r.height == self.colour.height
                assert r.bands == self.colour.bands

                predict = e(10, 10)
                result = r(10, 10)
                assert_almost_equal_objects(result, predict)

                predict = t(50, 50)
                result = r(50, 50)
                assert_almost_equal_objects(result, predict)

        test = self.colour > 3
        for x in all_formats:
            for y in all_formats:
                t = (self.mono + 10).cast(x)
                e = self.mono.cast(y)
                r = test.ifthenelse(t, e)

                assert r.width == self.colour.width
                assert r.height == self.colour.height
                assert r.bands == self.colour.bands

                cp = test(10, 10)
                tp = t(10, 10) * 3
                ep = e(10, 10) * 3
                predict = [te if ce != 0 else ee
                           for ce, te, ee in zip(cp, tp, ep)]
                result = r(10, 10)
                assert_almost_equal_objects(result, predict)

                cp = test(50, 50)
                tp = t(50, 50) * 3
                ep = e(50, 50) * 3
                predict = [te if ce != 0 else ee
                           for ce, te, ee in zip(cp, tp, ep)]
                result = r(50, 50)
                assert_almost_equal_objects(result, predict)

        test = self.colour > 3
        for x in all_formats:
            for y in all_formats:
                t = (self.mono + 10).cast(x)
                e = self.mono.cast(y)
                r = test.ifthenelse(t, e, blend=True)

                assert r.width == self.colour.width
                assert r.height == self.colour.height
                assert r.bands == self.colour.bands

                result = r(10, 10)
                assert_almost_equal_objects(result, [3, 3, 13])

        test = self.mono > 3
        r = test.ifthenelse([1, 2, 3], self.colour)
        assert r.width == self.colour.width
        assert r.height == self.colour.height
        assert r.bands == self.colour.bands
        assert r.format == self.colour.format
        assert r.interpretation == self.colour.interpretation
        result = r(10, 10)
        assert_almost_equal_objects(result, [2, 3, 4])
        result = r(50, 50)
        assert_almost_equal_objects(result, [1, 2, 3])

        test = self.mono
        r = test.ifthenelse([1, 2, 3], self.colour, blend=True)
        assert r.width == self.colour.width
        assert r.height == self.colour.height
        assert r.bands == self.colour.bands
        assert r.format == self.colour.format
        assert r.interpretation == self.colour.interpretation
        result = r(10, 10)
        assert_almost_equal_objects(result, [2, 3, 4], threshold=0.1)
        result = r(50, 50)
        assert_almost_equal_objects(result, [3.0, 4.9, 6.9], threshold=0.1)

    def test_switch(self):
        x = pyvips.Image.grey(256, 256, uchar=True)

        # slice into two at 128, we should get 50% of pixels in each half
        index = pyvips.Image.switch([x < 128, x >= 128])
        assert index.avg() == 0.5

        # slice into four
        index = pyvips.Image.switch([
            x < 64,
            x >= 64 and x < 128,
            x >= 128 and x < 192,
            x >= 192
        ])
        assert index.avg() == 1.5

        # no match should return n + 1
        index = pyvips.Image.switch([x == 1000, x == 2000])
        assert index.avg() == 2

    def test_insert(self):
        for x in all_formats:
            for y in all_formats:
                main = self.mono.cast(x)
                sub = self.colour.cast(y)
                r = main.insert(sub, 10, 10)

                assert r.width == main.width
                assert r.height == main.height
                assert r.bands == sub.bands

                a = r(10, 10)
                b = sub(0, 0)
                assert_almost_equal_objects(a, b)

                a = r(0, 0)
                b = main(0, 0) * 3
                assert_almost_equal_objects(a, b)

        for x in all_formats:
            for y in all_formats:
                main = self.mono.cast(x)
                sub = self.colour.cast(y)
                r = main.insert(sub, 10, 10, expand=True, background=100)

                assert r.width == main.width + 10
                assert r.height == main.height + 10
                assert r.bands == sub.bands

                a = r(r.width - 5, 5)
                assert_almost_equal_objects(a, [100, 100, 100])

    def test_arrayjoin(self):
        max_width = 0
        max_height = 0
        max_bands = 0
        for image in self.all_images:
            if image.width > max_width:
                max_width = image.width
            if image.height > max_height:
                max_height = image.height
            if image.bands > max_bands:
                max_bands = image.bands

        im = pyvips.Image.arrayjoin(self.all_images)
        assert im.width == max_width * len(self.all_images)
        assert im.height == max_height
        assert im.bands == max_bands

        im = pyvips.Image.arrayjoin(self.all_images, across=1)
        assert im.width == max_width
        assert im.height == max_height * len(self.all_images)
        assert im.bands == max_bands

        im = pyvips.Image.arrayjoin(self.all_images, shim=10)
        assert im.width == max_width * len(self.all_images) + 10 * (len(self.all_images) - 1)  # noqa: E501
        assert im.height == max_height
        assert im.bands == max_bands

    def test_msb(self):
        for fmt in unsigned_formats:
            mx = max_value[fmt]
            size = sizeof_format[fmt]
            test = (self.colour + mx / 8.0).cast(fmt)
            im = test.msb()

            before = test(10, 10)
            predict = [int(x) >> ((size - 1) * 8) for x in before]
            result = im(10, 10)
            assert_almost_equal_objects(result, predict)

            before = test(50, 50)
            predict = [int(x) >> ((size - 1) * 8) for x in before]
            result = im(50, 50)
            assert_almost_equal_objects(result, predict)

        for fmt in signed_formats:
            mx = max_value[fmt]
            size = sizeof_format[fmt]
            test = (self.colour + mx / 8.0).cast(fmt)
            im = test.msb()

            before = test(10, 10)
            predict = [128 + (int(x) >> ((size - 1) * 8)) for x in before]
            result = im(10, 10)
            assert_almost_equal_objects(result, predict)

            before = test(50, 50)
            predict = [128 + (int(x) >> ((size - 1) * 8)) for x in before]
            result = im(50, 50)
            assert_almost_equal_objects(result, predict)

        for fmt in unsigned_formats:
            mx = max_value[fmt]
            size = sizeof_format[fmt]
            test = (self.colour + mx / 8.0).cast(fmt)
            im = test.msb(band=1)

            before = [test(10, 10)[1]]
            predict = [int(x) >> ((size - 1) * 8) for x in before]
            result = im(10, 10)
            assert_almost_equal_objects(result, predict)

            before = [test(50, 50)[1]]
            predict = [int(x) >> ((size - 1) * 8) for x in before]
            result = im(50, 50)
            assert_almost_equal_objects(result, predict)

    def test_recomb(self):
        array = [[0.2, 0.5, 0.3]]

        def recomb(x):
            if isinstance(x, pyvips.Image):
                return x.recomb(array)
            else:
                sum = 0
                for i, c in zip(array[0], x):
                    sum += i * c
                return [sum]

        self.run_unary([self.colour], recomb, fmt=noncomplex_formats)

    def test_replicate(self):
        for fmt in all_formats:
            im = self.colour.cast(fmt)

            test = im.replicate(10, 10)
            assert test.width == self.colour.width * 10
            assert test.height == self.colour.height * 10

            before = im(10, 10)
            after = test(10 + im.width * 2, 10 + im.width * 2)
            assert_almost_equal_objects(before, after)

            before = im(50, 50)
            after = test(50 + im.width * 2, 50 + im.width * 2)
            assert_almost_equal_objects(before, after)

    def test_rot45(self):
        # test has a quarter-circle in the bottom right
        test = self.colour.crop(0, 0, 51, 51)
        for fmt in all_formats:
            im = test.cast(fmt)

            im2 = im.rot45()
            before = im(50, 50)
            after = im2(25, 50)
            assert_almost_equal_objects(before, after)

            for a, b in zip(rot45_angles, rot45_angle_bonds):
                im2 = im.rot45(angle=a)
                after = im2.rot45(angle=b)
                diff = (after - im).abs().max()
                assert diff == 0

    def test_rot(self):
        # test has a quarter-circle in the bottom right
        test = self.colour.crop(0, 0, 51, 51)
        for fmt in all_formats:
            im = test.cast(fmt)

            im2 = im.rot(pyvips.Angle.D90)
            before = im(50, 50)
            after = im2(0, 50)
            assert_almost_equal_objects(before, after)

            for a, b in zip(rot_angles, rot_angle_bonds):
                im2 = im.rot(a)
                after = im2.rot(b)
                diff = (after - im).abs().max()
                assert diff == 0

    def test_autorot(self):
        rotation_images = os.path.join(IMAGES, 'rotation')
        files = os.listdir(rotation_images)
        files.sort()

        meta = {
            0: {'w': 290, 'h': 442},
            1: {'w': 308, 'h': 410},
            2: {'w': 308, 'h': 410},
            3: {'w': 308, 'h': 410},
            4: {'w': 308, 'h': 410},
            5: {'w': 231, 'h': 308},
            6: {'w': 231, 'h': 308},
            7: {'w': 231, 'h': 308},
            8: {'w': 231, 'h': 308},
        }

        i = 0
        for f in files:
            if '.autorot.' not in f and not f.startswith('.'):
                source_filename = os.path.join(rotation_images, f)

                actual_filename = temp_filename(self.tempdir, '.jpg')

                pyvips.Image.new_from_file(source_filename).autorot().write_to_file(actual_filename)

                actual = pyvips.Image.new_from_file(actual_filename)

                assert actual.width == meta[i]['w']
                assert actual.height == meta[i]['h']
                assert actual.get('orientation') if actual.get_typeof('orientation') else None is None
                i = i + 1

    def test_scaleimage(self):
        for fmt in noncomplex_formats:
            test = self.colour.cast(fmt)

            im = test.scaleimage()
            assert im.max() == 255
            assert im.min() == 0

            im = test.scaleimage(log=True)
            assert im.max() == 255

    def test_subsample(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            im = test.subsample(3, 3)
            assert im.width == test.width // 3
            assert im.height == test.height // 3

            before = test(60, 60)
            after = im(20, 20)
            assert_almost_equal_objects(before, after)

    def test_zoom(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            im = test.zoom(3, 3)
            assert im.width == test.width * 3
            assert im.height == test.height * 3

            before = test(50, 50)
            after = im(150, 150)
            assert_almost_equal_objects(before, after)

    def test_wrap(self):
        for fmt in all_formats:
            test = self.colour.cast(fmt)

            im = test.wrap()
            assert im.width == test.width
            assert im.height == test.height

            before = test(0, 0)
            after = im(50, 50)
            assert_almost_equal_objects(before, after)

            before = test(50, 50)
            after = im(0, 0)
            assert_almost_equal_objects(before, after)


if __name__ == '__main__':
    pytest.main()
