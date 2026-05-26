#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_random.h>
#include <gui/gui.h>
#include <input/input.h>
#include <math.h>

#define TAG "VillainGenerator"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

// ---------------------------------------------------------------------------
// Word banks. A villain alias is <TITLE> <ADJECTIVE> <NOUN>.
// ---------------------------------------------------------------------------
static const char* const kTitles[] = {
    "Doctor",   "Lord",     "Baron",    "Madame",
    "Professor","Captain",  "Master",   "Count",
};
static const char* const kAdjectives[] = {
    "Crimson",  "Obsidian", "Atomic",   "Voltaic", "Spectral", "Toxic",
    "Iron",     "Phantom",  "Vile",     "Quantum", "Hollow",   "Molten",
};
static const char* const kNouns[] = {
    "Skull",    "Fang",     "Talon",    "Vortex",  "Inferno",  "Shadow",
    "Pulse",    "Hex",      "Reign",    "Cipher",  "Maw",      "Bolt",
};
static const char* const kSchemes[] = {
    "the satellites answer only to me",
    "your cities will hum at my frequency",
    "the vault opens at midnight",
    "no hero leaves the third floor",
    "tomorrow's currency bears my face",
    "the power grid is mine before dawn",
    "compliance is the simplest mercy",
    "the world will kneel by Tuesday",
};

#define ARR_LEN(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    uint32_t seed;
    uint8_t title;
    uint8_t adj;
    uint8_t noun;
    uint8_t scheme;
    uint8_t points; // emblem vertex count
    uint8_t step; // emblem skip factor
} VillainState;

typedef enum {
    VillainScreenSplash,
    VillainScreenMain,
} VillainScreen;

#define VILLAIN_SPLASH_TIMEOUT_MS 3500

typedef struct {
    FuriMessageQueue* input_queue;
    FuriMutex* mutex;
    VillainState villain;
    VillainScreen screen;
    uint32_t splash_start;
    bool running;
} VillainApp;

// Deterministic small RNG so a seed reproduces the same emblem.
static uint32_t lcg_next(uint32_t* s) {
    *s = (*s * 1664525u) + 1013904223u;
    return *s;
}

static void villain_roll(VillainState* v) {
    v->seed = furi_hal_random_get();
    uint32_t s = v->seed;
    v->title = lcg_next(&s) % ARR_LEN(kTitles);
    v->adj = lcg_next(&s) % ARR_LEN(kAdjectives);
    v->noun = lcg_next(&s) % ARR_LEN(kNouns);
    v->scheme = lcg_next(&s) % ARR_LEN(kSchemes);
    v->points = 5 + (lcg_next(&s) % 5); // 5..9 vertices
    uint8_t max_step = (v->points - 1) / 2;
    v->step = 2 + (lcg_next(&s) % (max_step > 1 ? (max_step - 1) : 1));
    if(v->step >= v->points) v->step = 2;
}

// A jagged lightning bolt, anchored to (cx, cy), scaled by r.
static void draw_bolt(Canvas* canvas, int cx, int cy, int r) {
    int x0 = cx + (r * 2) / 3, y0 = cy - r;
    int x1 = cx - r / 3, y1 = cy;
    int x2 = cx + r / 3, y2 = cy;
    int x3 = cx - (r * 2) / 3, y3 = cy + r;
    canvas_draw_line(canvas, x0, y0, x1, y1);
    canvas_draw_line(canvas, x1, y1, x2, y2);
    canvas_draw_line(canvas, x2, y2, x3, y3);
}

// Procedural menace emblem: star-polygon ringed and slashed by a bolt.
static void draw_emblem(Canvas* canvas, const VillainState* v, int cx, int cy, int r) {
    int n = v->points;
    int step = v->step;

    int px[16];
    int py[16];
    for(int i = 0; i < n; i++) {
        double a = (2.0 * M_PI * i) / n - (M_PI / 2.0);
        px[i] = cx + (int)lround(cos(a) * r);
        py[i] = cy + (int)lround(sin(a) * r);
    }

    canvas_draw_circle(canvas, cx, cy, r + 3);

    int idx = 0;
    for(int i = 0; i < n; i++) {
        int next = (idx + step) % n;
        canvas_draw_line(canvas, px[idx], py[idx], px[next], py[next]);
        idx = next;
    }

    for(int i = 0; i < n; i++) {
        canvas_draw_disc(canvas, px[i], py[i], 1);
    }

    draw_bolt(canvas, cx, cy, r - 2);
}

static const VillainState kSplashEmblem = {.points = 5, .step = 2};

static void draw_splash(Canvas* canvas) {
    canvas_clear(canvas);

    draw_emblem(canvas, &kSplashEmblem, 20, 32, 14);
    draw_emblem(canvas, &kSplashEmblem, 108, 32, 14);

    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 16, AlignCenter, AlignTop, "VILLAIN");
    canvas_draw_str_aligned(canvas, 64, 30, AlignCenter, AlignTop, "GENERATOR");

    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 64, 47, AlignCenter, AlignTop, "Dept. of Menace");
    canvas_draw_str_aligned(canvas, 64, 56, AlignCenter, AlignTop, "press any key");
}

static void villain_draw_callback(Canvas* canvas, void* ctx) {
    VillainApp* app = ctx;
    furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);

    if(app->screen == VillainScreenSplash) {
        draw_splash(canvas);
        furi_mutex_release(app->mutex);
        return;
    }

    const VillainState* v = &app->villain;

    canvas_clear(canvas);

    char name[48];
    snprintf(
        name,
        sizeof(name),
        "%s %s %s",
        kTitles[v->title],
        kAdjectives[v->adj],
        kNouns[v->noun]);

    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 2, AlignCenter, AlignTop, name);

    draw_emblem(canvas, v, 64, 35, 16);

    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 64, 56, AlignCenter, AlignTop, kSchemes[v->scheme]);

    furi_mutex_release(app->mutex);
}

static void villain_input_callback(InputEvent* event, void* ctx) {
    VillainApp* app = ctx;
    furi_message_queue_put(app->input_queue, event, FuriWaitForever);
}

int32_t villain_generator_app(void* p) {
    UNUSED(p);

    VillainApp* app = malloc(sizeof(VillainApp));
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->running = true;
    app->screen = VillainScreenSplash;
    app->splash_start = furi_get_tick();
    villain_roll(&app->villain);

    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, villain_draw_callback, app);
    view_port_input_callback_set(view_port, villain_input_callback, app);

    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &event, 100) != FuriStatusOk) {
            if(app->screen == VillainScreenSplash &&
               (furi_get_tick() - app->splash_start) >= VILLAIN_SPLASH_TIMEOUT_MS) {
                furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);
                app->screen = VillainScreenMain;
                furi_mutex_release(app->mutex);
                view_port_update(view_port);
            }
            continue;
        }
        if(event.type != InputTypeShort && event.type != InputTypeRepeat) {
            continue;
        }
        if(event.key == InputKeyBack) {
            app->running = false;
            continue;
        }
        if(app->screen == VillainScreenSplash) {
            furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);
            app->screen = VillainScreenMain;
            furi_mutex_release(app->mutex);
            view_port_update(view_port);
            continue;
        }
        switch(event.key) {
        case InputKeyOk:
        case InputKeyRight:
        case InputKeyLeft:
        case InputKeyUp:
        case InputKeyDown:
            furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);
            villain_roll(&app->villain);
            furi_mutex_release(app->mutex);
            view_port_update(view_port);
            break;
        default:
            break;
        }
    }

    gui_remove_view_port(gui, view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
