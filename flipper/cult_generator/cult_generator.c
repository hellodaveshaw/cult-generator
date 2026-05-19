#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_random.h>
#include <gui/gui.h>
#include <input/input.h>
#include <math.h>

#define TAG "CultGenerator"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

// ---------------------------------------------------------------------------
// Word banks. A cult name is <ADJECTIVE> <NOUN> of the <DOMAIN>.
// ---------------------------------------------------------------------------
static const char* const kAdjectives[] = {
    "Hollow",  "Crimson", "Silent",  "Eternal", "Gilded",  "Wretched",
    "Veiled",  "Ashen",   "Forsaken","Radiant", "Obsidian","Withered",
};
static const char* const kNouns[] = {
    "Order",   "Choir",   "Communion","Circle",  "Vigil",   "Covenant",
    "Lodge",   "Synod",   "Brood",    "Hand",    "Eye",     "Maw",
};
static const char* const kDomains[] = {
    "Static",  "Glass",   "the Drift","Embers",  "the Hum", "Salt",
    "Rust",    "the Veil","Lanterns", "the Tide","Moths",   "the Loop",
};
static const char* const kProphecies[] = {
    "the signal returns at dusk",
    "count the doors, not the keys",
    "what was sold will be unsold",
    "the ledger remembers everyone",
    "feed the machine your name",
    "no refunds beyond the threshold",
    "the third buyer never leaves",
    "all carts converge at midnight",
};

#define ARR_LEN(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    uint32_t seed;
    uint8_t adj;
    uint8_t noun;
    uint8_t domain;
    uint8_t prophecy;
    uint8_t points; // sigil vertex count
    uint8_t step; // sigil skip factor
} CultState;

typedef enum {
    CultScreenSplash,
    CultScreenMain,
} CultScreen;

#define CULT_SPLASH_TIMEOUT_MS 3500

typedef struct {
    FuriMessageQueue* input_queue;
    FuriMutex* mutex;
    CultState cult;
    CultScreen screen;
    uint32_t splash_start;
    bool running;
} CultApp;

// Deterministic small RNG so a seed reproduces the same sigil.
static uint32_t lcg_next(uint32_t* s) {
    *s = (*s * 1664525u) + 1013904223u;
    return *s;
}

static void cult_roll(CultState* c) {
    c->seed = furi_hal_random_get();
    uint32_t s = c->seed;
    c->adj = lcg_next(&s) % ARR_LEN(kAdjectives);
    c->noun = lcg_next(&s) % ARR_LEN(kNouns);
    c->domain = lcg_next(&s) % ARR_LEN(kDomains);
    c->prophecy = lcg_next(&s) % ARR_LEN(kProphecies);
    c->points = 5 + (lcg_next(&s) % 5); // 5..9 vertices
    uint8_t max_step = (c->points - 1) / 2;
    c->step = 2 + (lcg_next(&s) % (max_step > 1 ? (max_step - 1) : 1)); // 2..max
    if(c->step >= c->points) c->step = 2;
}

// Draw a procedural star-polygon sigil centred at (cx, cy).
static void draw_sigil(Canvas* canvas, const CultState* c, int cx, int cy, int r) {
    int n = c->points;
    int step = c->step;

    int px[16];
    int py[16];
    for(int i = 0; i < n; i++) {
        // -PI/2 so the top vertex points up.
        double a = (2.0 * M_PI * i) / n - (M_PI / 2.0);
        px[i] = cx + (int)lround(cos(a) * r);
        py[i] = cy + (int)lround(sin(a) * r);
    }

    canvas_draw_circle(canvas, cx, cy, r + 3);

    // Connect every "step"-th vertex to weave the star.
    int idx = 0;
    for(int i = 0; i < n; i++) {
        int next = (idx + step) % n;
        canvas_draw_line(canvas, px[idx], py[idx], px[next], py[next]);
        idx = next;
    }

    // Vertex nodes + a watching eye in the centre.
    for(int i = 0; i < n; i++) {
        canvas_draw_disc(canvas, px[i], py[i], 1);
    }
    canvas_draw_circle(canvas, cx, cy, 3);
    canvas_draw_dot(canvas, cx, cy);
}

// Fixed clean pentagram used as the splash emblem.
static const CultState kSplashSigil = {.points = 5, .step = 2};

static void draw_splash(Canvas* canvas) {
    canvas_clear(canvas);

    draw_sigil(canvas, &kSplashSigil, 20, 32, 14);
    draw_sigil(canvas, &kSplashSigil, 108, 32, 14);

    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 16, AlignCenter, AlignTop, "CULT");
    canvas_draw_str_aligned(canvas, 64, 30, AlignCenter, AlignTop, "GENERATOR");

    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 64, 47, AlignCenter, AlignTop, "Cult of Customs");
    canvas_draw_str_aligned(canvas, 64, 56, AlignCenter, AlignTop, "press any key");
}

static void cult_draw_callback(Canvas* canvas, void* ctx) {
    CultApp* app = ctx;
    furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);

    if(app->screen == CultScreenSplash) {
        draw_splash(canvas);
        furi_mutex_release(app->mutex);
        return;
    }

    const CultState* c = &app->cult;

    canvas_clear(canvas);

    char name[48];
    snprintf(
        name,
        sizeof(name),
        "%s %s of %s",
        kAdjectives[c->adj],
        kNouns[c->noun],
        kDomains[c->domain]);

    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 2, AlignCenter, AlignTop, name);

    draw_sigil(canvas, c, 64, 35, 16);

    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(
        canvas, 64, 56, AlignCenter, AlignTop, kProphecies[c->prophecy]);

    furi_mutex_release(app->mutex);
}

static void cult_input_callback(InputEvent* event, void* ctx) {
    CultApp* app = ctx;
    furi_message_queue_put(app->input_queue, event, FuriWaitForever);
}

int32_t cult_generator_app(void* p) {
    UNUSED(p);

    CultApp* app = malloc(sizeof(CultApp));
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->running = true;
    app->screen = CultScreenSplash;
    app->splash_start = furi_get_tick();
    cult_roll(&app->cult);

    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, cult_draw_callback, app);
    view_port_input_callback_set(view_port, cult_input_callback, app);

    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &event, 100) != FuriStatusOk) {
            // Auto-advance the splash after the timeout elapses.
            if(app->screen == CultScreenSplash &&
               (furi_get_tick() - app->splash_start) >= CULT_SPLASH_TIMEOUT_MS) {
                furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);
                app->screen = CultScreenMain;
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
        if(app->screen == CultScreenSplash) {
            // Any key dismisses the splash and reveals the first cult.
            furi_check(furi_mutex_acquire(app->mutex, FuriWaitForever) == FuriStatusOk);
            app->screen = CultScreenMain;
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
            cult_roll(&app->cult);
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
