#include <vips/vips8>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

using vips::VImage;

namespace {

enum class ImageType {
  UNKNOWN,
  JPEG,
  PNG,
  WEBP,
  TIFF,
  GIF,
  JP2,
  SVG,
  HEIF,
  PDF,
  MAGICK,
  OPENSLIDE,
  PPM,
  FITS,
  EXR,
  JXL,
  RAD,
  DCRAW,
  UHDR,
  VIPS,
  RAW,
};

enum class Canvas {
  CROP,           // cover
  EMBED,          // contain
  IGNORE_ASPECT,  // fill
  MAX,            // inside
  MIN,            // outside
};

enum class OutputFormat {
  JPEG = 0,
  PNG = 1,
  WEBP = 2,
  AVIF = 3,
};

void ensure_vips_init() {
  static std::once_flag once;
  std::call_once(once, []() {
    if (VIPS_INIT("kf-native-helper")) {
      throw std::runtime_error("Failed to initialize libvips");
    }
    vips_cache_set_max(0);
    vips_concurrency_set(1);
    g_log_set_handler(
        "VIPS",
        static_cast<GLogLevelFlags>(G_LOG_LEVEL_WARNING),
        [](const gchar *, GLogLevelFlags, const gchar *, gpointer) {},
        nullptr);
  });
}

ImageType determine_image_type(const uint8_t *buffer, size_t length) {
  static const std::unordered_map<std::string, ImageType> loader_to_type = {
      {"VipsForeignLoadJpegFile", ImageType::JPEG},
      {"VipsForeignLoadJpegBuffer", ImageType::JPEG},
      {"VipsForeignLoadPngFile", ImageType::PNG},
      {"VipsForeignLoadPngBuffer", ImageType::PNG},
      {"VipsForeignLoadWebpFile", ImageType::WEBP},
      {"VipsForeignLoadWebpBuffer", ImageType::WEBP},
      {"VipsForeignLoadTiffFile", ImageType::TIFF},
      {"VipsForeignLoadTiffBuffer", ImageType::TIFF},
      {"VipsForeignLoadGifFile", ImageType::GIF},
      {"VipsForeignLoadGifBuffer", ImageType::GIF},
      {"VipsForeignLoadNsgifFile", ImageType::GIF},
      {"VipsForeignLoadNsgifBuffer", ImageType::GIF},
      {"VipsForeignLoadJp2kBuffer", ImageType::JP2},
      {"VipsForeignLoadJp2kFile", ImageType::JP2},
      {"VipsForeignLoadSvgFile", ImageType::SVG},
      {"VipsForeignLoadSvgBuffer", ImageType::SVG},
      {"VipsForeignLoadHeifFile", ImageType::HEIF},
      {"VipsForeignLoadHeifBuffer", ImageType::HEIF},
      {"VipsForeignLoadPdfFile", ImageType::PDF},
      {"VipsForeignLoadPdfBuffer", ImageType::PDF},
      {"VipsForeignLoadMagickFile", ImageType::MAGICK},
      {"VipsForeignLoadMagickBuffer", ImageType::MAGICK},
      {"VipsForeignLoadMagick7File", ImageType::MAGICK},
      {"VipsForeignLoadMagick7Buffer", ImageType::MAGICK},
      {"VipsForeignLoadOpenslideFile", ImageType::OPENSLIDE},
      {"VipsForeignLoadPpmFile", ImageType::PPM},
      {"VipsForeignLoadFitsFile", ImageType::FITS},
      {"VipsForeignLoadOpenexr", ImageType::EXR},
      {"VipsForeignLoadJxlFile", ImageType::JXL},
      {"VipsForeignLoadJxlBuffer", ImageType::JXL},
      {"VipsForeignLoadRadFile", ImageType::RAD},
      {"VipsForeignLoadRadBuffer", ImageType::RAD},
      {"VipsForeignLoadDcRawFile", ImageType::DCRAW},
      {"VipsForeignLoadDcRawBuffer", ImageType::DCRAW},
      {"VipsForeignLoadUhdr", ImageType::UHDR},
      {"VipsForeignLoadUhdrFile", ImageType::UHDR},
      {"VipsForeignLoadUhdrBuffer", ImageType::UHDR},
      {"VipsForeignLoadVips", ImageType::VIPS},
      {"VipsForeignLoadVipsFile", ImageType::VIPS},
      {"VipsForeignLoadRaw", ImageType::RAW},
  };
  ImageType type = ImageType::UNKNOWN;
  const char *load = vips_foreign_find_load_buffer(
      const_cast<uint8_t *>(buffer), length);
  if (load != nullptr) {
    auto it = loader_to_type.find(load);
    if (it != loader_to_type.end()) {
      type = it->second;
    }
  }
  if (type == ImageType::UHDR) {
    type = ImageType::JPEG;
  }
  return type;
}

bool supports_page(ImageType t) {
  return t == ImageType::WEBP || t == ImageType::MAGICK ||
         t == ImageType::GIF || t == ImageType::JP2 ||
         t == ImageType::TIFF || t == ImageType::HEIF ||
         t == ImageType::JXL || t == ImageType::PDF;
}

vips::VOption *options_for_type(ImageType t, int page = 0) {
  vips::VOption *option = VImage::option()
                              ->set("access", VIPS_ACCESS_RANDOM)
                              ->set("fail_on", VIPS_FAIL_ON_TRUNCATED);
  if (supports_page(t)) {
    option->set("n", 1)->set("page", std::max(0, page));
  }
  if (t == ImageType::SVG || t == ImageType::PDF) {
    option->set("dpi", 72.0);
  } else if (t == ImageType::TIFF) {
    option->set("subifd", -1);
  } else if (t == ImageType::MAGICK) {
    option->set("density", "72");
  }
  return option;
}

bool is_16bit(VipsInterpretation interp) {
  return interp == VIPS_INTERPRETATION_RGB16 ||
         interp == VIPS_INTERPRETATION_GREY16;
}

bool has_profile(VImage image) {
  return image.get_typeof(VIPS_META_ICC_NAME) == VIPS_TYPE_BLOB;
}

int exif_orientation(VImage image) {
  if (image.get_typeof(VIPS_META_ORIENTATION) != 0) {
    return image.get_int(VIPS_META_ORIENTATION);
  }
  return 0;
}

VImage remove_exif_orientation(VImage image) {
  VImage copy = image.copy();
  copy.remove(VIPS_META_ORIENTATION);
  copy.remove("exif-ifd0-Orientation");
  return copy;
}

VImage remove_animation_properties(VImage image) {
  VImage copy = image.copy();
  copy.remove(VIPS_META_PAGE_HEIGHT);
  copy.remove("delay");
  copy.remove("loop");
  return copy;
}

VImage set_animation_properties_single(VImage image) {
  VImage copy = image.copy();
  copy.set("loop", 1);
  return copy;
}

std::tuple<VipsAngle, bool> calc_exif_rotation_and_flop(int orient) {
  VipsAngle rotate = VIPS_ANGLE_D0;
  bool flop = false;
  switch (orient) {
    case 6: rotate = VIPS_ANGLE_D90; break;
    case 3: rotate = VIPS_ANGLE_D180; break;
    case 8: rotate = VIPS_ANGLE_D270; break;
    case 2: flop = true; break;
    case 7: flop = true; rotate = VIPS_ANGLE_D270; break;
    case 4: flop = true; rotate = VIPS_ANGLE_D180; break;
    case 5: flop = true; rotate = VIPS_ANGLE_D90; break;
  }
  return std::make_tuple(rotate, flop);
}

std::pair<double, double> resolve_shrink(
    int width, int height, int target_width, int target_height, Canvas canvas) {
  double hshrink = 1.0;
  double vshrink = 1.0;

  if (target_width > 0 && target_height > 0) {
    hshrink = static_cast<double>(width) / target_width;
    vshrink = static_cast<double>(height) / target_height;
    switch (canvas) {
      case Canvas::CROP:
      case Canvas::MIN:
        if (hshrink < vshrink) {
          vshrink = hshrink;
        } else {
          hshrink = vshrink;
        }
        break;
      case Canvas::EMBED:
      case Canvas::MAX:
        if (hshrink > vshrink) {
          vshrink = hshrink;
        } else {
          hshrink = vshrink;
        }
        break;
      case Canvas::IGNORE_ASPECT:
        break;
    }
  } else if (target_width > 0) {
    hshrink = static_cast<double>(width) / target_width;
    if (canvas != Canvas::IGNORE_ASPECT) {
      vshrink = hshrink;
    }
  } else if (target_height > 0) {
    vshrink = static_cast<double>(height) / target_height;
    if (canvas != Canvas::IGNORE_ASPECT) {
      hshrink = vshrink;
    }
  }

  hshrink = std::min(hshrink, static_cast<double>(width));
  vshrink = std::min(vshrink, static_cast<double>(height));
  return std::make_pair(hshrink, vshrink);
}

std::vector<double> rgba_as_colourspace(
    const std::vector<double> &rgba,
    VipsInterpretation interp,
    bool premultiply) {
  if (rgba.size() < 3) {
    return rgba;
  }
  VImage pixel = VImage::new_matrix(1, 1);
  pixel.set("bands", static_cast<int>(rgba.size()));
  pixel = pixel.new_from_image(rgba).colourspace(
      interp, VImage::option()->set("source_space", VIPS_INTERPRETATION_sRGB));
  if (premultiply) {
    pixel = pixel.premultiply();
  }
  return pixel(0, 0);
}

std::tuple<VImage, std::vector<double>> apply_alpha(
    VImage image, const std::vector<double> &colour, bool premultiply) {
  double multiplier = is_16bit(image.interpretation()) ? 256.0 : 1.0;
  std::vector<double> alpha_colour;
  if (image.bands() > 2) {
    alpha_colour = {
        multiplier * colour[0],
        multiplier * colour[1],
        multiplier * colour[2],
    };
  } else {
    alpha_colour = {
        multiplier * (0.2126 * colour[0] + 0.7152 * colour[1] + 0.0722 * colour[2]),
    };
  }
  if (colour[3] < 255.0 || image.has_alpha()) {
    int extra_bands = image.bands() > 4 ? image.bands() - 3 : 1;
    alpha_colour.insert(alpha_colour.end(), extra_bands, colour[3] * multiplier);
  }
  alpha_colour = rgba_as_colourspace(alpha_colour, image.interpretation(), premultiply);
  if (colour[3] < 255.0 && !image.has_alpha()) {
    image = image.bandjoin_const({255.0 * multiplier});
  }
  return std::make_tuple(image, alpha_colour);
}

void assert_dimensions(VImage image, ImageType t) {
  int height = image.get_typeof(VIPS_META_PAGE_HEIGHT) == G_TYPE_INT
                   ? image.get_int(VIPS_META_PAGE_HEIGHT)
                   : image.height();
  if (t == ImageType::JPEG && (image.width() > 65535 || height > 65535)) {
    throw std::runtime_error("Processed image is too large for the JPEG format");
  }
  if (t == ImageType::WEBP && (image.width() > 16383 || height > 16383)) {
    throw std::runtime_error("Processed image is too large for the WebP format");
  }
  if (t == ImageType::HEIF && (image.width() > 16384 || height > 16384)) {
    throw std::runtime_error("Processed image is too large for the HEIF format");
  }
}

void vips_progress_cb(VipsImage *im, VipsProgress *progress, int *timeout) {
  if (*timeout > 0 && progress->run >= *timeout) {
    vips_image_set_kill(im, true);
    vips_error("timeout", "%d%% complete", progress->percent);
    *timeout = 0;
  }
}

void set_timeout(VImage image, int seconds) {
  if (seconds > 0) {
    VipsImage *im = image.get_image();
    if (im->progress_signal == nullptr) {
      int *timeout = VIPS_NEW(im, int);
      *timeout = seconds;
      g_signal_connect(im, "eval", G_CALLBACK(vips_progress_cb), timeout);
      vips_image_set_progress(im, true);
    }
  }
}

char *dup_cstr(const std::string &s) {
  char *out = static_cast<char *>(std::malloc(s.size() + 1));
  if (out != nullptr) {
    std::memcpy(out, s.c_str(), s.size() + 1);
  }
  return out;
}

VImage set_density(VImage image, double dpi) {
  double pixels_per_mm = dpi / 25.4;
  VImage copy = image.copy();
  copy.get_image()->Xres = pixels_per_mm;
  copy.get_image()->Yres = pixels_per_mm;
  return copy;
}

}  // namespace

extern "C" {

int kf_vips_resize(
    const uint8_t *in_buf,
    size_t in_len,
    int32_t req_width,
    int32_t req_height,
    int32_t format_code,
    int32_t fit_code,
    int32_t quality,
    uint64_t max_pixels,
    int32_t timeout_seconds,
    size_t max_output_bytes,
    uint8_t **out_buf,
    size_t *out_len,
    int32_t *out_width,
    int32_t *out_height,
    char **out_format,
    char **out_err) {
  *out_buf = nullptr;
  *out_len = 0;
  *out_width = 0;
  *out_height = 0;
  *out_format = nullptr;
  *out_err = nullptr;

  try {
    ensure_vips_init();

    if (in_buf == nullptr || in_len == 0) {
      throw std::runtime_error("Input buffer contains unsupported image format");
    }

    Canvas canvas = Canvas::CROP;
    switch (fit_code) {
      case 0: canvas = Canvas::CROP; break;
      case 1: canvas = Canvas::EMBED; break;
      case 2: canvas = Canvas::IGNORE_ASPECT; break;
      case 3: canvas = Canvas::MAX; break;
      case 4: canvas = Canvas::MIN; break;
      default: throw std::runtime_error("Unsupported fit mode");
    }

    OutputFormat out_fmt = OutputFormat::JPEG;
    switch (format_code) {
      case 0: out_fmt = OutputFormat::JPEG; break;
      case 1: out_fmt = OutputFormat::PNG; break;
      case 2: out_fmt = OutputFormat::WEBP; break;
      case 3: out_fmt = OutputFormat::AVIF; break;
      default: throw std::runtime_error("Unsupported output format");
    }

    ImageType input_type = determine_image_type(in_buf, in_len);
    if (input_type == ImageType::UNKNOWN) {
      throw std::runtime_error("Input buffer contains unsupported image format");
    }

    int primary_page = 0;
    VImage image;
    try {
      vips::VOption *option = options_for_type(input_type, primary_page);
      image = VImage::new_from_buffer(
          const_cast<uint8_t *>(in_buf), in_len, nullptr, option);
      if (input_type == ImageType::SVG || input_type == ImageType::PDF ||
          input_type == ImageType::MAGICK) {
        image = set_density(image, 72.0);
      } else if (input_type == ImageType::HEIF &&
                 image.get_typeof(VIPS_META_N_PAGES) == G_TYPE_INT &&
                 image.get_typeof("heif-primary") == G_TYPE_INT &&
                 image.get_int(VIPS_META_N_PAGES) > 1 &&
                 image.get_int("heif-primary") != 0) {
        primary_page = image.get_int("heif-primary");
        option = options_for_type(input_type, primary_page);
        image = VImage::new_from_buffer(
            const_cast<uint8_t *>(in_buf), in_len, nullptr, option);
      }
    } catch (const std::runtime_error &err) {
      throw std::runtime_error(std::string("Input buffer has corrupt header: ") + err.what());
    }

    if (max_pixels > 0 &&
        static_cast<uint64_t>(image.width()) * static_cast<uint64_t>(image.height()) > max_pixels) {
      throw std::runtime_error("Input image exceeds pixel limit");
    }

    // Match sharp's metadata().autoOrient + resultPixels check before resizing.
    VipsAngle auto_rotation = VIPS_ANGLE_D0;
    bool auto_flop = false;
    std::tie(auto_rotation, auto_flop) =
        calc_exif_rotation_and_flop(exif_orientation(image));

    int raw_w = image.width();
    int raw_h = image.height();
    int auto_w = (auto_rotation == VIPS_ANGLE_D90 || auto_rotation == VIPS_ANGLE_D270) ? raw_h : raw_w;
    int auto_h = (auto_rotation == VIPS_ANGLE_D90 || auto_rotation == VIPS_ANGLE_D270) ? raw_w : raw_h;

    if (max_pixels > 0) {
      double rp;
      if (req_width > 0 && req_height > 0 && canvas != Canvas::MIN) {
        rp = static_cast<double>(req_width) * static_cast<double>(req_height);
      } else {
        double sw = (req_width > 0 ? static_cast<double>(req_width) : 0.0) / static_cast<double>(auto_w);
        double sh = (req_height > 0 ? static_cast<double>(req_height) : 0.0) / static_cast<double>(auto_h);
        double sc = std::max(sw, sh);
        rp = static_cast<double>(auto_w) * sc * static_cast<double>(auto_h) * sc;
      }
      if (rp > static_cast<double>(max_pixels)) {
        throw std::runtime_error(
            "The result would have more than " + std::to_string(max_pixels) +
            " pixels: the image is " + std::to_string(auto_w) + " x " +
            std::to_string(auto_h) + ". Choose a smaller width or height, or give both.");
      }
    }

    int target_width = req_width;
    int target_height = req_height;
    int target_resize_w = req_width;
    int target_resize_h = req_height;
    if (auto_rotation == VIPS_ANGLE_D90 || auto_rotation == VIPS_ANGLE_D270) {
      std::swap(target_resize_w, target_resize_h);
    }

    int input_width = image.width();
    int input_height = image.height();
    double hshrink = 1.0;
    double vshrink = 1.0;
    std::tie(hshrink, vshrink) =
        resolve_shrink(input_width, input_height, target_resize_w, target_resize_h, canvas);

    int jpeg_shrink_on_load = 1;
    double scale = 1.0;
    bool should_pre_shrink = (target_resize_w > 0 || target_resize_h > 0);
    if (should_pre_shrink) {
      double shrink = std::min(hshrink, vshrink);
      if (input_type == ImageType::JPEG) {
        if (shrink >= 8.0) {
          jpeg_shrink_on_load = 8;
        } else if (shrink >= 4.0) {
          jpeg_shrink_on_load = 4;
        } else if (shrink >= 2.0) {
          jpeg_shrink_on_load = 2;
        }
        if (jpeg_shrink_on_load > 1 && static_cast<int>(shrink) == jpeg_shrink_on_load) {
          jpeg_shrink_on_load /= 2;
        }
      } else if (input_type == ImageType::WEBP && shrink > 1.0) {
        scale = 1.0 / shrink;
      } else if (input_type == ImageType::SVG || input_type == ImageType::PDF) {
        scale = 1.0 / shrink;
      }
    }

    if (jpeg_shrink_on_load > 1) {
      vips::VOption *option =
          options_for_type(input_type, primary_page)->set("shrink", jpeg_shrink_on_load);
      VipsBlob *blob = vips_blob_new(nullptr, in_buf, in_len);
      try {
        image = VImage::jpegload_buffer(blob, option);
      } catch (...) {
        vips_area_unref(reinterpret_cast<VipsArea *>(blob));
        throw;
      }
      vips_area_unref(reinterpret_cast<VipsArea *>(blob));
    } else if (scale != 1.0) {
      vips::VOption *option = options_for_type(input_type, primary_page)->set("scale", scale);
      VipsBlob *blob = vips_blob_new(nullptr, in_buf, in_len);
      try {
        if (input_type == ImageType::WEBP) {
          image = VImage::webpload_buffer(blob, option);
        } else if (input_type == ImageType::SVG) {
          image = VImage::svgload_buffer(blob, option);
        } else if (input_type == ImageType::PDF) {
          image = VImage::pdfload_buffer(blob, option);
          image = set_density(image, 72.0);
        }
      } catch (...) {
        vips_area_unref(reinterpret_cast<VipsArea *>(blob));
        throw;
      }
      vips_area_unref(reinterpret_cast<VipsArea *>(blob));
    } else if (input_type == ImageType::SVG && (image.width() > 32767 || image.height() > 32767)) {
      throw std::runtime_error("Input SVG image exceeds 32767x32767 pixel limit");
    }

    image = remove_exif_orientation(image);

    if (!image.gainmap().is_null()) {
      image = image.copy();
      image.remove("gainmap");
      image.remove("gainmap-data");
    }

    input_width = image.width();
    input_height = image.height();
    std::tie(hshrink, vshrink) =
        resolve_shrink(input_width, input_height, target_resize_w, target_resize_h, canvas);

    const char *processing_profile =
        image.interpretation() == VIPS_INTERPRETATION_RGB16 ? "p3" : "srgb";
    bool imported_to_p3 = false;
    if (has_profile(image) &&
        image.interpretation() != VIPS_INTERPRETATION_LABS &&
        image.interpretation() != VIPS_INTERPRETATION_GREY16) {
      try {
        image = image.icc_transform(
            processing_profile,
            VImage::option()
                ->set("embedded", true)
                ->set("depth", is_16bit(image.interpretation()) ? 16 : 8)
                ->set("intent", VIPS_INTENT_PERCEPTUAL));
        imported_to_p3 = image.interpretation() == VIPS_INTERPRETATION_RGB16;
      } catch (...) {
        // Ignore invalid embedded ICC profile, matching sharp.
        vips_error_clear();
      }
    } else if (image.interpretation() == VIPS_INTERPRETATION_CMYK) {
      image = image.icc_transform(
          processing_profile,
          VImage::option()
              ->set("input_profile", "cmyk")
              ->set("intent", VIPS_INTENT_PERCEPTUAL));
    }

    bool should_resize = hshrink != 1.0 || vshrink != 1.0;
    VipsBandFormat premultiply_format = image.format();
    bool should_premultiply = image.has_alpha() && should_resize;
    if (should_premultiply) {
      image = image.premultiply().cast(premultiply_format);
    }

    if (should_resize) {
      image = image.resize(
          1.0 / hshrink,
          VImage::option()
              ->set("vscale", 1.0 / vshrink)
              ->set("kernel", VIPS_KERNEL_LANCZOS3));
    }

    if (auto_rotation != VIPS_ANGLE_D0) {
      image = image.rot(auto_rotation);
    }
    if (auto_flop) {
      image = image.flip(VIPS_DIRECTION_HORIZONTAL);
    }

    input_width = image.width();
    input_height = image.height();
    if (target_width <= 0) {
      target_width = input_width;
    }
    if (target_height <= 0) {
      target_height = input_height;
    }

    const std::vector<double> resize_bg = {0.0, 0.0, 0.0, 255.0};
    if (input_width != target_width || input_height != target_height) {
      if (canvas == Canvas::EMBED) {
        std::vector<double> background;
        std::tie(image, background) = apply_alpha(image, resize_bg, should_premultiply);
        int left = (target_width - input_width) / 2;
        int top = (target_height - input_height) / 2;
        int width = std::max(input_width, target_width);
        int height = std::max(input_height, target_height);
        image = image.embed(
            left,
            top,
            width,
            height,
            VImage::option()
                ->set("extend", VIPS_EXTEND_BACKGROUND)
                ->set("background", background));
      } else if (canvas == Canvas::CROP) {
        if (target_width > input_width) target_width = input_width;
        if (target_height > input_height) target_height = input_height;
        int left = (input_width - target_width + 1) / 2;
        int top = (input_height - target_height + 1) / 2;
        int width = std::min(input_width, target_width);
        int height = std::min(input_height, target_height);
        image = image.extract_area(left, top, width, height);
      }
    }

    if (should_premultiply) {
      image = image.unpremultiply().cast(premultiply_format);
    }

    if (is_16bit(image.interpretation())) {
      image = image.cast(VIPS_FORMAT_USHORT);
    }
    if (imported_to_p3) {
      image = image.icc_transform(
          "srgb",
          VImage::option()
              ->set("input_profile", "p3")
              ->set("intent", VIPS_INTENT_PERCEPTUAL));
    }
    if (image.interpretation() != VIPS_INTERPRETATION_sRGB) {
      image = image.colourspace(
          VIPS_INTERPRETATION_sRGB,
          VImage::option()->set("source_space", image.interpretation()));
    }

    int final_w = image.width();
    int final_h = image.height();
    image = set_animation_properties_single(image);
    set_timeout(image, timeout_seconds);

    VipsArea *area = nullptr;
    const char *fmt_name = "jpeg";
    if (out_fmt == OutputFormat::JPEG) {
      assert_dimensions(image, ImageType::JPEG);
      area = reinterpret_cast<VipsArea *>(image.jpegsave_buffer(
          VImage::option()
              ->set("keep", VIPS_FOREIGN_KEEP_NONE)
              ->set("Q", quality)
              ->set("interlace", false)
              ->set("subsample_mode", VIPS_FOREIGN_SUBSAMPLE_ON)
              ->set("trellis_quant", false)
              ->set("quant_table", 0)
              ->set("overshoot_deringing", false)
              ->set("optimize_scans", false)
              ->set("optimize_coding", true)));
      fmt_name = "jpeg";
    } else if (out_fmt == OutputFormat::PNG) {
      assert_dimensions(image, ImageType::PNG);
      area = reinterpret_cast<VipsArea *>(image.pngsave_buffer(
          VImage::option()
              ->set("keep", VIPS_FOREIGN_KEEP_NONE)
              ->set("interlace", false)
              ->set("compression", 6)
              ->set("filter", VIPS_FOREIGN_PNG_FILTER_NONE)
              ->set("palette", false)
              ->set("Q", 100)
              ->set("effort", 7)
              ->set("bitdepth", is_16bit(image.interpretation()) ? 16 : 8)
              ->set("dither", 1.0)));
      fmt_name = "png";
    } else if (out_fmt == OutputFormat::WEBP) {
      assert_dimensions(image, ImageType::WEBP);
      area = reinterpret_cast<VipsArea *>(image.webpsave_buffer(
          VImage::option()
              ->set("keep", VIPS_FOREIGN_KEEP_NONE)
              ->set("Q", quality)
              ->set("lossless", false)
              ->set("near_lossless", false)
              ->set("smart_subsample", false)
              ->set("smart_deblock", false)
              ->set("preset", VIPS_FOREIGN_WEBP_PRESET_DEFAULT)
              ->set("effort", 4)
              ->set("min_size", false)
              ->set("mixed", false)
              ->set("exact", false)
              ->set("alpha_q", 100)));
      fmt_name = "webp";
    } else if (out_fmt == OutputFormat::AVIF) {
      assert_dimensions(image, ImageType::HEIF);
      image = remove_animation_properties(image);
      area = reinterpret_cast<VipsArea *>(image.heifsave_buffer(
          VImage::option()
              ->set("keep", VIPS_FOREIGN_KEEP_NONE)
              ->set("Q", quality)
              ->set("compression", VIPS_FOREIGN_HEIF_COMPRESSION_AV1)
              ->set("effort", 4)
              ->set("bitdepth", 8)
              ->set("tune", "auto")
              ->set("subsample_mode", VIPS_FOREIGN_SUBSAMPLE_OFF)
              ->set("lossless", false)));
      fmt_name = "heif";
    }

    if (area == nullptr) {
      throw std::runtime_error("libvips returned empty output buffer");
    }

    if (max_output_bytes > 0 && area->length > max_output_bytes) {
      vips_area_unref(area);
      throw std::runtime_error(
          "The result exceeds " + std::to_string(max_output_bytes / (1024 * 1024)) +
          " MB. Choose a smaller size, or another format.");
    }

    uint8_t *copy = static_cast<uint8_t *>(std::malloc(area->length));
    if (copy == nullptr && area->length > 0) {
      vips_area_unref(area);
      throw std::runtime_error("Out of memory copying resized image");
    }
    if (area->length > 0) {
      std::memcpy(copy, area->data, area->length);
    }
    size_t len = area->length;
    vips_area_unref(area);

    *out_buf = copy;
    *out_len = len;
    *out_width = final_w;
    *out_height = final_h;
    *out_format = dup_cstr(fmt_name);
    return 0;
  } catch (const std::exception &e) {
    vips_error_clear();
    *out_err = dup_cstr(e.what());
    return 1;
  } catch (...) {
    vips_error_clear();
    *out_err = dup_cstr("Image resize failed with unknown error");
    return 1;
  }
}

void kf_vips_free(void *ptr) {
  std::free(ptr);
}

}  // extern "C"
