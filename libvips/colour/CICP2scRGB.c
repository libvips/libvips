/* Turn image with CICP metadata to scRGB colourspace.
 *
 * 26/11/25 [Starbix]
 * 	- from uhdr2scRGB.c
 */

/*

	This file is part of VIPS.

	VIPS is free software; you can redistribute it and/or modify
	it under the terms of the GNU Lesser General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU Lesser General Public License for more details.

	You should have received a copy of the GNU Lesser General Public License
	along with this program; if not, write to the Free Software
	Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
	02110-1301  USA

 */

/*

	These files are distributed with VIPS - https://github.com/libvips/libvips

 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif /*HAVE_CONFIG_H*/
#include <glib/gi18n-lib.h>

#include <stdio.h>
#include <math.h>

#include <vips/vips.h>
#include <vips/internal.h>

#include "pcolour.h"

/**
 * VipsCICPColourPrimaries:
 * @VIPS_CICP_COLOUR_PRIMARIES_BT709:
 * @VIPS_CICP_COLOUR_PRIMARIES_UNSPECIFIED:
 * @VIPS_CICP_COLOUR_PRIMARIES_BT470M:
 * @VIPS_CICP_COLOUR_PRIMARIES_BT470BG:
 * @VIPS_CICP_COLOUR_PRIMARIES_BT601:
 * @VIPS_CICP_COLOUR_PRIMARIES_SMPTE240:
 * @VIPS_CICP_COLOUR_PRIMARIES_GENERIC_FILM:
 * @VIPS_CICP_COLOUR_PRIMARIES_BT2020:
 * @VIPS_CICP_COLOUR_PRIMARIES_SMPTE428:
 * @VIPS_CICP_COLOUR_PRIMARIES_SMPTE431: Also knows as dci-p3
 * @VIPS_CICP_COLOUR_PRIMARIES_SMPTE432: Also known as display-p3
 * @VIPS_CICP_COLOUR_PRIMARIES_EBU3213:
 *
 * The set of supported CICP primaries. See [method@Image.CICP2scRGB].
 */

/**
 * VipsCICPTransferCharacteristics:
 * @VIPS_CICP_TRANSFER_BT709:
 * @VIPS_CICP_TRANSFER_UNSPECIFIED:
 * @VIPS_CICP_TRANSFER_BT470M: Gamma 2.2
 * @VIPS_CICP_TRANSFER_BT470BG: Gamma 2.8
 * @VIPS_CICP_TRANSFER_BT601:
 * @VIPS_CICP_TRANSFER_SMPTE240:
 * @VIPS_CICP_TRANSFER_LINEAR:
 * @VIPS_CICP_TRANSFER_LOG_100:
 * @VIPS_CICP_TRANSFER_LOG_100_SQRT10:
 * @VIPS_CICP_TRANSFER_IEC61966:
 * @VIPS_CICP_TRANSFER_BT1361:
 * @VIPS_CICP_TRANSFER_SRGB:
 * @VIPS_CICP_TRANSFER_BT2020_10BIT:
 * @VIPS_CICP_TRANSFER_BT2020_12BIT:
 * @VIPS_CICP_TRANSFER_PQ : Also known as ITU-R BT.2100 PQ
 * @VIPS_CICP_TRANSFER_SMPTE428:
 * @VIPS_CICP_TRANSFER_HLG: Also known as ITU-R BT.2100 HLG
 *
 * The set of supported CICP transfer functions. See [method@Image.CICP2scRGB].
 */

/**
 * VipsCICPMatrixCoefficients:
 * @VIPS_CICP_MATRIX_RGB: Identity
 * @VIPS_CICP_MATRIX_BT709:
 * @VIPS_CICP_MATRIX_UNSPECIFIED:
 * @VIPS_CICP_MATRIX_FCC:
 * @VIPS_CICP_MATRIX_BT470BG:
 * @VIPS_CICP_MATRIX_BT601:
 * @VIPS_CICP_MATRIX_SMPTE240:
 * @VIPS_CICP_MATRIX_YCGCO:
 * @VIPS_CICP_MATRIX_BT2020_NCL:
 * @VIPS_CICP_MATRIX_BT2020_CL:
 * @VIPS_CICP_MATRIX_SMPTE2085:
 * @VIPS_CICP_MATRIX_CHROMA_NCL:
 * @VIPS_CICP_MATRIX_CHROMA_CL:
 * @VIPS_CICP_MATRIX_ICTCP:
 *
 * The CICP matrix coefficients. Only the identity matrix is supported.
 */

gboolean
vips__image_is_cicp(VipsImage *image)
{
	return
		vips_image_get_typeof(image, VIPS_META_CICP_COLOUR_PRIMARIES) &&
		vips_image_get_typeof(image, VIPS_META_CICP_TRANSFER_CHARACTERISTICS) &&
		vips_image_get_typeof(image, VIPS_META_CICP_MATRIX_COEFFICIENTS) &&
		vips_image_get_typeof(image, VIPS_META_CICP_FULL_RANGE_FLAG);
}

/* Read a complete CICP record. Error for missing or invalid tags.
 */
int
vips__image_get_cicp(VipsImage *image,
	int *cicp_primaries, int *cicp_transfer, int *cicp_matrix, int *cicp_range)
{
	if (vips_image_get_int(image,
			VIPS_META_CICP_COLOUR_PRIMARIES, cicp_primaries) ||
		vips_image_get_int(image,
			VIPS_META_CICP_TRANSFER_CHARACTERISTICS, cicp_transfer) ||
		vips_image_get_int(image,
			VIPS_META_CICP_MATRIX_COEFFICIENTS, cicp_matrix) ||
		vips_image_get_int(image,
			VIPS_META_CICP_FULL_RANGE_FLAG, cicp_range))
		return -1;

	if (*cicp_primaries < 0 ||
		*cicp_primaries > 255 ||
		*cicp_transfer < 0 ||
		*cicp_transfer > 255 ||
		*cicp_matrix < 0 ||
		*cicp_matrix > 255 ||
		*cicp_range < 0 ||
		*cicp_range > 1) {
		vips_error("CICP", "%s", _("values out of range"));
		return -1;
	}

	return 0;
}

/* Check for a decodable CICP record with an HDR transfer function.
 */
gboolean
vips__image_is_cicp_hdr(VipsImage *image)
{
	if (vips__image_is_cicp(image)) {
		int cicp_primaries;
		int cicp_transfer;
		int cicp_matrix;
		int cicp_range;
		if (vips__image_get_cicp(image,
			&cicp_primaries, &cicp_transfer, &cicp_matrix, &cicp_range))
			return FALSE;

		return cicp_transfer == VIPS_CICP_TRANSFER_PQ ||
			cicp_transfer == VIPS_CICP_TRANSFER_HLG;
	}

	return FALSE;
}

/* Check if the image has a usable CICP record
 */
gboolean
vips__image_has_usable_cicp(VipsImage *image)
{
	if (vips__image_is_cicp(image)) {
		int cicp_primaries;
		int cicp_transfer;
		int cicp_matrix;
		int cicp_range;
		if (vips__image_get_cicp(image,
			&cicp_primaries, &cicp_transfer, &cicp_matrix, &cicp_range))
			return FALSE;

		return cicp_primaries != VIPS_CICP_COLOUR_PRIMARIES_UNSPECIFIED ||
			cicp_transfer != VIPS_CICP_TRANSFER_UNSPECIFIED;
	}

	return FALSE;
}

void
vips__image_remove_cicp(VipsImage *image)
{
	vips_image_remove(image, VIPS_META_CICP_COLOUR_PRIMARIES);
	vips_image_remove(image, VIPS_META_CICP_TRANSFER_CHARACTERISTICS);
	vips_image_remove(image, VIPS_META_CICP_MATRIX_COEFFICIENTS);
	vips_image_remove(image, VIPS_META_CICP_FULL_RANGE_FLAG);
}

gboolean
vips__image_is_clli(VipsImage *image)
{
	return
		vips_image_get_typeof(image,
			VIPS_META_CLLI_MAX_CONTENT_LIGHT_LEVEL) &&
		vips_image_get_typeof(image,
			VIPS_META_CLLI_MAX_FRAME_AVERAGE_LIGHT_LEVEL);
}

/* Get the CLLI tags, error for missing or invalid tags.
 */
int
vips__image_get_clli(VipsImage *image, int *cicp_max, int *cicp_average)
{
	if (vips_image_get_int(image, VIPS_META_CLLI_MAX_CONTENT_LIGHT_LEVEL,
			cicp_max) ||
		vips_image_get_int(image, VIPS_META_CLLI_MAX_FRAME_AVERAGE_LIGHT_LEVEL,
			cicp_average))
		return -1;

	if (*cicp_max < 0 ||
		*cicp_max > 65535 ||
		*cicp_average < 0 ||
		*cicp_average > 65535) {
		vips_error("CLLI", "%s", _("values out of range"));
		return -1;
	}

	return 0;
}

void
vips__image_remove_clli(VipsImage *image)
{
	vips_image_remove(image, VIPS_META_CLLI_MAX_CONTENT_LIGHT_LEVEL);
	vips_image_remove(image, VIPS_META_CLLI_MAX_FRAME_AVERAGE_LIGHT_LEVEL);
}

typedef struct _VipsCICP2scRGB {
	VipsColourCode parent;

	VipsCICPColourPrimaries colour_primaries;
	VipsCICPTransferCharacteristics transfer_characteristics;
	VipsCICPMatrixCoefficients matrix_coefficients;
	int full_range_flag;

	/* Conversion matrix from source primaries to BT.709 (scRGB).
	 */
	float conversion_matrix[9];

	/* Luminance coefficients for source primaries (Y row of
	 * primaries-to-XYZ matrix), used by HLG OOTF.
	 */
	float luminance_coeffs[3];

	/* Pre-computed transfer function LUT. Maps integer sample
	 * values directly to linear-light floats, combining
	 * normalisation and inverse transfer in one lookup.
	 * 256 entries for uchar, 65536 for ushort.
	 */
	float *transfer_lut;
	int lut_size;

} VipsCICP2scRGB;

typedef VipsColourClass VipsCICP2scRGBClass;

G_DEFINE_TYPE(VipsCICP2scRGB, vips_CICP2scRGB, VIPS_TYPE_COLOUR_CODE);

static void
vips_CICP2scRGB_dispose(GObject *gobject)
{
	VipsCICP2scRGB *cicp = (VipsCICP2scRGB *) gobject;

	VIPS_FREE(cicp->transfer_lut);

	G_OBJECT_CLASS(vips_CICP2scRGB_parent_class)->dispose(gobject);
}

static const float BT2020_to_BT709[9] = {
	1.660491f, -0.58764114f, -0.07284986f,
	-0.12455047f, 1.1328999f, -0.00834942f,
	-0.01815076f, -0.1005789f, 1.11872966f
};

/* Bradford chromatic adaptation.
 */
static const float DCI_P3_to_BT709[9] = {
	1.15751641f, -0.15496238f, -0.00255403f,
	-0.04150007f, 1.04556792f, -0.00406785f,
	-0.01805004f, -0.07857827f, 1.09662831f
};

static const float Display_P3_to_BT709[9] = {
	1.22494018f, -0.224940176f, -6.95071840e-17f,
	-0.0420569547f, 1.04205695f, 3.05868274e-17f,
	-0.0196375546f, -0.0786360456f, 1.09827360f
};

/* Bradford chromatic adaptation (Illuminant C -> D65).
 */
static const float BT470M_to_BT709[9] = {
	1.48615685f, -0.40355491f, -0.08260194f,
	-0.02510111f, 0.95402469f, 0.07107642f,
	-0.02722400f, -0.04409523f, 1.07131924f
};

static const float BT470BG_to_BT709[9] = {
	1.04404321f, -0.04404321f, 0.0f,
	0.0f, 1.0f, 0.0f,
	0.0f, 0.01179338f, 0.98820662f
};

/* BT.601 / SMPTE 170M / SMPTE 240M share the same primaries.
 */
static const float BT601_to_BT709[9] = {
	0.93954206f, 0.05018136f, 0.01027658f,
	0.01777222f, 0.96579286f, 0.01643491f,
	-0.00162160f, -0.00436975f, 1.00599135f
};

/* Bradford chromatic adaptation (Illuminant C -> D65).
 */
static const float GenericFilm_to_BT709[9] = {
	1.34617592f, -0.33919507f, -0.00698084f,
	-0.04735102f, 1.06605153f, -0.01870051f,
	-0.02166498f, -0.06131310f, 1.08297808f
};

static const float EBU3213_to_BT709[9] = {
	1.02525246f, -0.02654753f, 0.00129508f,
	0.01939351f, 0.94802801f, 0.03257848f,
	-0.00176953f, -0.00144232f, 1.00321185f
};

static const float *
vips_CICP2scRGB_get_matrix(VipsCICPColourPrimaries primaries)
{
	switch (primaries) {
	case VIPS_CICP_COLOUR_PRIMARIES_BT2020:
		return BT2020_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_SMPTE431:
		return DCI_P3_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_SMPTE432:
		return Display_P3_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_BT470M:
		return BT470M_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_BT470BG:
		return BT470BG_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_BT601:
	case VIPS_CICP_COLOUR_PRIMARIES_SMPTE240:
		return BT601_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_GENERIC_FILM:
		return GenericFilm_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_EBU3213:
		return EBU3213_to_BT709;

	case VIPS_CICP_COLOUR_PRIMARIES_BT709:
	default:
		return BT709_to_BT709;
	}
}

static inline float
vips_pq_eotf(float E)
{
	const float m1 = 2610.0f / 16384.0f;
	const float m2 = 2523.0f / 4096.0f * 128.0f;
	const float c1 = 3424.0f / 4096.0f;
	const float c2 = 2413.0f / 4096.0f * 32.0f;
	const float c3 = 2392.0f / 4096.0f * 32.0f;

	if (E <= 0.0f)
		return 0.0f;

	float Em2 = powf(E, 1.0f / m2);
	float numerator = fmaxf(Em2 - c1, 0.0f);
	float denominator = c2 - c3 * Em2;

	if (denominator <= 0.0f)
		return 0.0f;

	float linear = powf(numerator / denominator, 1.0f / m1);

	/* linear is in [0, 1] representing [0, 10000] nits, and scRGB 1.0 is
	 * reference white.
	 */
	return linear * (10000.0f / HDR_REFERENCE_WHITE);
}

static inline float
vips_hlg_inverse_oetf(float E)
{
	/* Constants from H.273 Table 3, value 18 (ARIB STD-B67).
	 * This is only the inverse OETF (signal -> scene-linear).
	 * The full HLG EOTF also requires the OOTF, applied separately
	 * via vips_hlg_ootf() since it is a cross-channel operation.
	 */
	const float a = 0.17883277f;
	const float b = 0.28466892f;
	const float c = 0.55991073f;

	if (E <= 0.0f)
		return 0.0f;

	if (E <= 0.5f)
		return E * E / 3.0f;
	else
		return (expf((E - c) / a) + b) / 12.0f;
}

/* BT.2100-2 Table 5: HLG OOTF for a 1000-nit reference display.
 * Converts scene-linear RGB to display-linear, scaled to scRGB units.
 *
 * OOTF: F_d = alpha * Y_s^(gamma-1) * E_s
 *   alpha = L_W = 1000 nits (HLG nominal peak luminance)
 *   gamma = 1.2 (for L_W = 1000 nits)
 *   Y_s = luminance using source primaries' coefficients
 *
 * Output scaled by 1/HDR_REFERENCE_WHITE so that 1.0 is reference white.
 */
static inline void
vips_hlg_ootf(float *r, float *g, float *b, const float *luminance)
{
	const float alpha = 1000.0f / HDR_REFERENCE_WHITE;
	const float gamma_minus_1 = 0.2f;

	float Y_s = luminance[0] * *r + luminance[1] * *g + luminance[2] * *b;

	if (Y_s <= 0.0f) {
		*r = 0.0f;
		*g = 0.0f;
		*b = 0.0f;
		return;
	}

	float factor = alpha * powf(Y_s, gamma_minus_1);

	*r *= factor;
	*g *= factor;
	*b *= factor;
}

static inline float
vips_bt709_inverse_oetf(float E)
{
	/* BT.709 / BT.601 / BT.2020 share the same curve.
	 * Analytical constants for C0/C1 continuity.
	 */
	const float alpha = 1.09929682680944f;
	const float linear_beta = 0.018053968510807f;
	const float signal_beta = 4.5f * linear_beta;

	if (E < 0.0f)
		return 0.0f;

	if (E < signal_beta)
		return E / 4.5f;
	else
		return powf((E + (alpha - 1.0f)) / alpha, 1.0f / 0.45f);
}

static inline float
vips_sRGB_inverse_oetf(float E)
{
	const float linear_beta = 0.003041282560128f;
	const float slope = 12.92f;
	const float signal_beta = slope * linear_beta;
	const float alpha = 1.05501071894759f;
	const float gamma = 2.4f;

	if (E < 0.0f)
		return 0.0f;

	if (E <= signal_beta)
		return E / slope;
	else
		return powf((E + (alpha - 1.0f)) / alpha, gamma);
}

static inline float
vips_CICP2scRGB_transfer(VipsCICPTransferCharacteristics transfer, float in)
{
	switch (transfer) {
	case VIPS_CICP_TRANSFER_PQ:
		return vips_pq_eotf(in);

	case VIPS_CICP_TRANSFER_HLG:
		return vips_hlg_inverse_oetf(in);

	case VIPS_CICP_TRANSFER_BT709:
	case VIPS_CICP_TRANSFER_BT601:
	case VIPS_CICP_TRANSFER_BT2020_10BIT:
	case VIPS_CICP_TRANSFER_BT2020_12BIT:
		return vips_bt709_inverse_oetf(in);

	case VIPS_CICP_TRANSFER_SMPTE240: {
		const float alpha = 1.11157219592173f;
		const float linear_beta = 0.022821585529445f;
		const float slope = 4.0f;

		if (in < slope * linear_beta)
			return in / slope;
		else
			return powf((in + (alpha - 1.0f)) / alpha, 1.0f / 0.45f);
	}

	case VIPS_CICP_TRANSFER_SRGB:
		return vips_sRGB_inverse_oetf(in);

	case VIPS_CICP_TRANSFER_BT470M:
		return powf(fmaxf(in, 0.0f), 2.2f); /* Gamma 2.2 */

	case VIPS_CICP_TRANSFER_BT470BG:
		return powf(fmaxf(in, 0.0f), 2.8f); /* Gamma 2.8 */

	case VIPS_CICP_TRANSFER_LINEAR:
		return in;

	case VIPS_CICP_TRANSFER_LOG_100:
		/* V = 1.0 + Log10(Lc) / 2.0 for Lc >= 0.01, else 0.
		 * Inverse: Lc = 10^(2*(V-1)) for V > 0, else 0.
		 */
		return in > 0.0f ? powf(10.0f, 2.0f * (in - 1.0f)) : 0.0f;

	case VIPS_CICP_TRANSFER_LOG_100_SQRT10:
		/* V = 1.0 + Log10(Lc) / 2.5 for Lc >= Sqrt(10)/1000, else 0.
		 * Inverse: Lc = 10^(2.5*(V-1)) for V > 0, else 0.
		 */
		return in > 0.0f ? powf(10.0f, 2.5f * (in - 1.0f)) : 0.0f;

	case VIPS_CICP_TRANSFER_IEC61966:
	case VIPS_CICP_TRANSFER_BT1361: {
		/* BT.709 curve extended to negative values via odd symmetry.
		 * IEC 61966-2-4 (xvYCC) and BT.1361 both use this form.
		 */
		if (in >= 0.0f)
			return vips_bt709_inverse_oetf(in);
		else
			return -vips_bt709_inverse_oetf(-in);
	}

	case VIPS_CICP_TRANSFER_SMPTE428: {
		/* SMPTE ST 428-1: V = (48 * Lo / 52.37)^(1/2.6)
		 * Inverse: Lo = (52.37/48) * V^2.6
		 * Lo is display-referred, with 1.0 at the 48 cd/m² reference white.
		 */
		return (52.37f / 48.0f) * powf(fmaxf(in, 0.0f), 2.6f);
	}

	default:
		/* Unknown transfer -- pass through unchanged.
		 */
		return in;
	}
}

/* Build a transfer function LUT that maps integer sample values
 * directly to linear-light floats. Combines normalisation (divide
 * by max_val) and inverse transfer into one table lookup.
 */
static float *
vips_CICP2scRGB_build_lut(VipsCICPTransferCharacteristics transfer, int n)
{
	float *lut = g_new(float, n);
	const float scale = 1.0f / (n - 1);

	for (int i = 0; i < n; i++)
		lut[i] = vips_CICP2scRGB_transfer(transfer, i * scale);

	return lut;
}

static int
vips_CICP2scRGB_build(VipsObject *object)
{
	VipsColour *colour = VIPS_COLOUR(object);
	VipsColourCode *code = VIPS_COLOUR_CODE(object);
	VipsCICP2scRGB *cicp = (VipsCICP2scRGB *) object;

	// input image we want
	if (code->in &&
		code->in->Type == VIPS_INTERPRETATION_RGB16) {
		code->input_format = VIPS_FORMAT_USHORT;
		code->input_interpretation = VIPS_INTERPRETATION_RGB16;
	}
	else if (code->in &&
		code->in->Type == VIPS_INTERPRETATION_scRGB) {
		code->input_format = VIPS_FORMAT_FLOAT;
		code->input_interpretation = VIPS_INTERPRETATION_scRGB;
	}
	else {
		code->input_format = VIPS_FORMAT_UCHAR;
		code->input_interpretation = VIPS_INTERPRETATION_sRGB;
	}

	colour->input_bands = 3;

	// output we make
	colour->interpretation = VIPS_INTERPRETATION_scRGB;
	colour->format = VIPS_FORMAT_FLOAT;

	/* Override CICP settings with image values, unless the settings have
	 * come from operation parameters.
	 *
	 * Unspecified CICP tags stay at the default.
	 */
	if (code->in &&
		vips__image_is_cicp(code->in)) {
		int cicp_primaries;
		int cicp_transfer;
		int cicp_matrix;
		int cicp_range;
		if (vips__image_get_cicp(code->in,
			&cicp_primaries, &cicp_transfer, &cicp_matrix, &cicp_range))
			return -1;

		if (!vips_object_argument_isset(object, "colour_primaries") &&
			cicp_primaries != VIPS_CICP_COLOUR_PRIMARIES_UNSPECIFIED)
			cicp->colour_primaries = cicp_primaries;

		if (!vips_object_argument_isset(object, "transfer_characteristics") &&
			cicp_transfer != VIPS_CICP_TRANSFER_UNSPECIFIED)
			cicp->transfer_characteristics = cicp_transfer;

		if (!vips_object_argument_isset(object, "matrix_coefficients") &&
			cicp_matrix != VIPS_CICP_MATRIX_UNSPECIFIED)
			cicp->matrix_coefficients = cicp_matrix;

		cicp->full_range_flag = cicp_range;
	}

	memcpy(cicp->conversion_matrix,
		vips_CICP2scRGB_get_matrix(cicp->colour_primaries), 9 * sizeof(float));
	memcpy(cicp->luminance_coeffs,
		vips_cicp_get_luminance(cicp->colour_primaries), 3 * sizeof(float));

	cicp->lut_size = code->input_format == VIPS_FORMAT_UCHAR ? 256 : 65536;
	cicp->transfer_lut =
		vips_CICP2scRGB_build_lut(cicp->transfer_characteristics,
			cicp->lut_size);

	if (VIPS_OBJECT_CLASS(vips_CICP2scRGB_parent_class)->build(object))
		return -1;

	return 0;
}

#define CICP2SCRGB_LOOP(TYPE) \
{ \
	TYPE *restrict p = (TYPE *) in[0]; \
	float *restrict q = (float *) out; \
	const float *restrict lut = cicp->transfer_lut; \
	const float *matrix = cicp->conversion_matrix; \
	const float *luminance = cicp->luminance_coeffs; \
	const gboolean is_hlg = \
		cicp->transfer_characteristics == VIPS_CICP_TRANSFER_HLG; \
\
	for (int i = 0; i < width; i++) { \
		float r = lut[p[0]]; \
		float g = lut[p[1]]; \
		float b = lut[p[2]]; \
		p += 3; \
\
		if (is_hlg) \
			vips_hlg_ootf(&r, &g, &b, luminance); \
\
		vips_cicp_apply_matrix(matrix, r, g, b, &q[0], &q[1], &q[2]); \
\
		q += 3; \
	} \
}

#define CICP2SCRGB_LOOPF(TYPE) \
{ \
	TYPE *restrict p = (TYPE *) in[0]; \
	float *restrict q = (float *) out; \
	const float *matrix = cicp->conversion_matrix; \
	const float *luminance = cicp->luminance_coeffs; \
	const gboolean is_hlg = \
		cicp->transfer_characteristics == VIPS_CICP_TRANSFER_HLG; \
\
	for (int i = 0; i < width; i++) { \
		float r = p[0]; \
		float g = p[1]; \
		float b = p[2]; \
		p += 3; \
\
		if (is_hlg) \
			vips_hlg_ootf(&r, &g, &b, luminance); \
\
		vips_cicp_apply_matrix(matrix, r, g, b, &q[0], &q[1], &q[2]); \
\
		q += 3; \
	} \
}

static void
vips_CICP2scRGB_line(VipsColour *colour, VipsPel *out, VipsPel **in, int width)
{
	VipsCICP2scRGB *cicp = (VipsCICP2scRGB *) colour;

	switch (colour->in[0]->BandFmt) {
	case VIPS_FORMAT_UCHAR:
		CICP2SCRGB_LOOP(VipsPel);
		break;

	case VIPS_FORMAT_USHORT:
		CICP2SCRGB_LOOP(unsigned short);
		break;

	case VIPS_FORMAT_FLOAT:
		CICP2SCRGB_LOOPF(float);
		break;

	default:
		g_assert_not_reached();
		break;
	}
}

static void
vips_CICP2scRGB_class_init(VipsCICP2scRGBClass *class)
{
	GObjectClass *gobject_class = G_OBJECT_CLASS(class);
	VipsObjectClass *object_class = (VipsObjectClass *) class;
	VipsColourClass *colour_class = VIPS_COLOUR_CLASS(class);

	gobject_class->dispose = vips_CICP2scRGB_dispose;
	gobject_class->set_property = vips_object_set_property;
	gobject_class->get_property = vips_object_get_property;

	object_class->nickname = "CICP2scRGB";
	object_class->description = _("transform CICP to scRGB");
	object_class->build = vips_CICP2scRGB_build;

	colour_class->process_line = vips_CICP2scRGB_line;

	VIPS_ARG_ENUM(class, "colour_primaries", 2,
		_("Colour primaries"),
		_("CICP colour primaries (H.273 Table 2)"),
		VIPS_ARGUMENT_OPTIONAL_INPUT,
		G_STRUCT_OFFSET(VipsCICP2scRGB, colour_primaries),
		VIPS_TYPE_CICP_COLOUR_PRIMARIES,
		VIPS_CICP_COLOUR_PRIMARIES_BT709);

	VIPS_ARG_ENUM(class, "transfer_characteristics", 3,
		_("Transfer characteristics"),
		_("CICP transfer characteristics (H.273 Table 3)"),
		VIPS_ARGUMENT_OPTIONAL_INPUT,
		G_STRUCT_OFFSET(VipsCICP2scRGB, transfer_characteristics),
		VIPS_TYPE_CICP_TRANSFER_CHARACTERISTICS,
		VIPS_CICP_TRANSFER_SRGB);

	VIPS_ARG_ENUM(class, "matrix_coefficients", 4,
		_("Matrix coefficients"),
		_("CICP matrix coefficients (H.273 Table 4)"),
		VIPS_ARGUMENT_OPTIONAL_INPUT,
		G_STRUCT_OFFSET(VipsCICP2scRGB, matrix_coefficients),
		VIPS_TYPE_CICP_MATRIX_COEFFICIENTS,
		VIPS_CICP_MATRIX_RGB);

}

static void
vips_CICP2scRGB_init(VipsCICP2scRGB *cicp)
{
	cicp->colour_primaries = VIPS_CICP_COLOUR_PRIMARIES_BT709;
	cicp->transfer_characteristics = VIPS_CICP_TRANSFER_SRGB;
	cicp->matrix_coefficients = VIPS_CICP_MATRIX_RGB;
}

/**
 * vips_CICP2scRGB: (method)
 * @in: input image
 * @out: (out): output image
 * @...: `NULL`-terminated list of optional named arguments
 *
 * Transform an image with CICP signal to scRGB. If present, the target colour
 * encoding is set by the CICP tags on @in. These can be overridden with those
 * specified via the optional CICP arguments.
 *
 * PQ and HLG are scaled so that 1.0 is BT.2408 reference white (203 nits).
 *
 * This operation does not remove CICP metadata from @out. The following tags
 * should be updated or removed to reflect the conversion:
 * - [const@META_CICP_COLOUR_PRIMARIES]
 * - [const@META_CICP_TRANSFER_CHARACTERISTICS]
 * - [const@META_CICP_MATRIX_COEFFICIENTS]
 * - [const@META_CICP_FULL_RANGE_FLAG]
 *
 * ::: tip "Optional arguments"
 *     * @colour_primaries: #VipsCICPColourPrimaries, target primaries (default %VIPS_CICP_COLOUR_PRIMARIES_BT709)
 *     * @transfer_characteristics: #VipsCICPTransferCharacteristics, target transfer (default %VIPS_CICP_TRANSFER_SRGB)
 *     * @matrix_coefficients: #VipsCICPMatrixCoefficients, target matrix (default %VIPS_CICP_MATRIX_RGB)
 *
 * ::: seealso
 *     [method@Image.scRGB2CICP].
 *
 * Returns: 0 on success, -1 on error
 */
int
vips_CICP2scRGB(VipsImage *in, VipsImage **out, ...)
{
	va_list ap;
	int result;

	va_start(ap, out);
	result = vips_call_split("CICP2scRGB", ap, in, out);
	va_end(ap);

	return result;
}
