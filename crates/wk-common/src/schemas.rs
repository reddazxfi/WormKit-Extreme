//! Curated schemas for popular WormKit modules + full VK code table for wkRemapKeys.

use crate::ini::IniDocument;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorKind {
    GenericIni,
    RemapKeys,
}

#[derive(Debug, Clone)]
pub struct KeySchema {
    pub section: &'static str,
    pub key: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub is_bool: bool,
    pub default_val: &'static str,
}

#[derive(Debug, Clone)]
pub struct ModuleSchema {
    pub dll_name: &'static str,
    pub display_name: &'static str,
    pub summary: &'static str,
    pub default_ini: &'static str,
    pub editor_kind: EditorKind,
    pub keys: &'static [KeySchema],
}

pub fn find_schema(dll_name: &str) -> Option<&'static ModuleSchema> {
    SCHEMAS
        .iter()
        .find(|s| s.dll_name.eq_ignore_ascii_case(dll_name))
}

pub static SCHEMAS: &[ModuleSchema] = &[
    ModuleSchema {
        dll_name: "wkRemapKeys.dll",
        display_name: "RemapKeys",
        summary: "In-game key remapper under [RemapKeys] (e.g. Space = Space, X; F1 = Q; supports #decimal/#0xHEX; ignores chat).",
        default_ini: "wkRemapKeys.ini",
        editor_kind: EditorKind::RemapKeys,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkLua.dll",
        display_name: "WormBench (wkLua)",
        summary: "Lua modding runtime, custom weapons, modern packs, and replay sync engine.",
        default_ini: "Mods\\WormBench.toml",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkSuperFrontend.dll",
        display_name: "SuperFrontendHD",
        summary: "High-resolution WA menu screens & HD graphics (graphics\\_super\\).",
        default_ini: "wkSuperFrontend.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "Misc",
                key: "Resolution",
                label: "Resolution",
                description: "Frontend output resolution mode: Auto, Game, Desktop, or Custom.",
                is_bool: false,
                default_val: "Auto",
            },
            KeySchema {
                section: "Misc",
                key: "CustomWidth",
                label: "Custom Width",
                description: "Custom frontend width in pixels (used when Resolution=Custom).",
                is_bool: false,
                default_val: "1280",
            },
            KeySchema {
                section: "Misc",
                key: "CustomHeight",
                label: "Custom Height",
                description: "Custom frontend height in pixels (used when Resolution=Custom).",
                is_bool: false,
                default_val: "720",
            },
            KeySchema {
                section: "Misc",
                key: "FontScaling",
                label: "Font Scaling",
                description: "Menu font scaling mode: Default, Lesser, or Off.",
                is_bool: false,
                default_val: "Default",
            },
            KeySchema {
                section: "Misc",
                key: "SetInternalResolution",
                label: "Internal Resolution",
                description: "Internal layout mode: Auto, 4x3, Graphics, Stretch, Classic, or Custom.",
                is_bool: false,
                default_val: "Auto",
            },
            KeySchema {
                section: "Misc",
                key: "CustomInternalWidth",
                label: "Custom Internal Width",
                description: "Custom internal layout width (when SetInternalResolution=Custom).",
                is_bool: false,
                default_val: "1280",
            },
            KeySchema {
                section: "Misc",
                key: "CustomInternalHeight",
                label: "Custom Internal Height",
                description: "Custom internal layout height (when SetInternalResolution=Custom).",
                is_bool: false,
                default_val: "720",
            },
            KeySchema {
                section: "Misc",
                key: "SuperGraphics",
                label: "Super Graphics",
                description: "Enable HD graphics packs under graphics\\_super\\ (1=on, 0=off).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Misc",
                key: "AutoScaleMissingGraphics",
                label: "Auto-Scale Missing Graphics",
                description: "Nearest-neighbor scale missing graphics to disk (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkJellyWorm.dll",
        display_name: "JellyWorm",
        summary: "Adds smooth physics/visual enhancements and community gameplay utilities.",
        default_ini: "wkJellyWorm.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[KeySchema {
            section: "General",
            key: "Enable",
            label: "Enable JellyWorm",
            description: "Master switch for wkJellyWorm.",
            is_bool: true,
            default_val: "1",
        }],
    },
    ModuleSchema {
        dll_name: "wkVista.dll",
        display_name: "wkVista",
        summary: "Fixes color/palette and compatibility issues on Windows Vista and newer.",
        default_ini: "wkVista.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkRubberWorm.dll",
        display_name: "RubberWorm",
        summary: "Extended physics and scheme features (gravity, bounciness, crater/wind mods).",
        default_ini: "wkRubberWorm.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[KeySchema {
            section: "RubberWorm",
            key: "Enable",
            label: "Enable RubberWorm",
            description: "Enables RubberWorm physics hooks.",
            is_bool: true,
            default_val: "1",
        }],
    },
    ModuleSchema {
        dll_name: "wkReSolution.dll",
        display_name: "ReSolution",
        summary: "Custom in-game resolutions and aspect ratio adjustments.",
        default_ini: "wkReSolution.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkHostingBuddy.dll",
        display_name: "HostingBuddy",
        summary: "WormNET HostingBuddy helper and lobby integration.",
        default_ini: "wkHostingBuddy.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkHostingBuddyController.dll",
        display_name: "HostingBuddy Controller",
        summary: "Frontend controls for HostingBuddy (known clash with WormBench).",
        default_ini: "wkHostingBuddyController.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkRealTime.dll",
        display_name: "RealTime",
        summary: "Real-time gameplay mod (known clash with WormBench).",
        default_ini: "wkRealTime.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkFKeyRearrange.dll",
        display_name: "F-Key Rearrange",
        summary: "Reorders weapon panel F-key rows under [FKeysSetup] (conflicts with WormBench).",
        default_ini: "wkFKeyRearrange.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "FKeyRearrange",
                key: "EnableModule",
                label: "Enable Module",
                description: "Set to 1 to enable FKeyRearrange.",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F0",
                label: "F0 Row",
                description: "Comma-separated weapon names for F0.",
                is_bool: false,
                default_val: "Jet Pack, Low Gravity, Fast Walk, Laser Sight, Invisibility",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F1",
                label: "F1 Row",
                description: "Comma-separated weapon names for F1.",
                is_bool: false,
                default_val: "Bazooka, Homing Missile, Mortar, Homing Pigeon, Sheep Launcher",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F2",
                label: "F2 Row",
                description: "Comma-separated weapon names for F2.",
                is_bool: false,
                default_val: "Grenade, Cluster Bomb, Banana Bomb, Battle Axe, Earth Quake",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F3",
                label: "F3 Row",
                description: "Comma-separated weapon names for F3.",
                is_bool: false,
                default_val: "Shotgun, Handgun, Uzi, Minigun, Longbow",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F4",
                label: "F4 Row",
                description: "Comma-separated weapon names for F4.",
                is_bool: false,
                default_val: "Fire Punch, Dragon Ball, Kamikaze, Suicide Bomber, Prod",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F5",
                label: "F5 Row",
                description: "Comma-separated weapon names for F5.",
                is_bool: false,
                default_val: "Dynamite, Mine, Sheep, Super Sheep, Aqua Sheep, Mole Bomb",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F6",
                label: "F6 Row",
                description: "Comma-separated weapon names for F6.",
                is_bool: false,
                default_val: "Air Strike, Napalm Strike, Mail Strike, Mine Strike, Mole Squadron",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F7",
                label: "F7 Row",
                description: "Comma-separated weapon names for F7.",
                is_bool: false,
                default_val: "BlowTorch, Pneumatic Drill, Girder, Baseball Bat, Girder Starter-Pack",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F8",
                label: "F8 Row",
                description: "Comma-separated weapon names for F8.",
                is_bool: false,
                default_val: "Ninja Rope, Bungee, Parachute, Teleport, Scales of Justice",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F9",
                label: "F9 Row",
                description: "Comma-separated weapon names for F9.",
                is_bool: false,
                default_val: "Super Banana Bomb, Holy Hand-Grenade, Flame Thrower, Salvation Army, MB Bomb",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F10",
                label: "F10 Row",
                description: "Comma-separated weapon names for F10.",
                is_bool: false,
                default_val: "Petrol Bomb, Skunk, Priceless Ming Vase, French Sheep Strike, Mike's Carpet Bomb",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F11",
                label: "F11 Row",
                description: "Comma-separated weapon names for F11.",
                is_bool: false,
                default_val: "Mad Cow, Old Woman, Concrete Donkey, Indian Nuclear Test, Armageddon",
            },
            KeySchema {
                section: "FKeysSetup",
                key: "F12",
                label: "F12 Row",
                description: "Comma-separated weapon names for F12.",
                is_bool: false,
                default_val: "Skip Go, Surrender, Select Worm, Freeze, Patsy's Magic Bullet",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkColorFix.dll",
        display_name: "ColorFix",
        summary: "Legacy Vista/Win7 palette fix (suspends explorer.exe; obsolete on WA 3.8.x).",
        default_ini: "wkColorFix.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    // --- Verified WormBench-compatible & active WA 3.8.1 community modules (worms2d.info) ---
    ModuleSchema {
        dll_name: "wkWormNAT2.dll",
        display_name: "WormNAT2",
        summary: "Allows hosting online games behind a router or firewall (WormBench-verified).",
        default_ini: "wkWormNAT2.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkTerrainSync.dll",
        display_name: "TerrainSync",
        summary: "Allows specifying custom terrains for the map generator (WormBench-verified).",
        default_ini: "wkTerrainSync.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkZRealTime.dll",
        display_name: "wkRealTime (wkZRealTime)",
        summary: "Real-Time online racing module (/realtime on; reads wkRealTime.ini; Direct IP recommended over WormNAT2).",
        default_ini: "wkRealTime.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkKick38.dll",
        display_name: "Kick38",
        summary: "Allows the host to kick players from in-game on WA 3.8.x (WormBench-verified).",
        default_ini: "wkKick38.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkMapGEN.dll",
        display_name: "MapGEN",
        summary: "Generates random PNG maps from the map editor (requires madCHook.dll in WA folder).",
        default_ini: "wkMapGEN.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkTrackMeBetter381.dll",
        display_name: "TrackMeBetter (3.8.1)",
        summary: "Tunes in-game camera tracking box via ConfinementPercentage (50, 100, or 200).",
        default_ini: "wkTrackMeBetter.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[KeySchema {
            section: "Settings",
            key: "ConfinementPercentage",
            label: "Confinement Percentage",
            description: "Camera tracking box size: 50 (1/4 screen), 100 (default 1/2), or 200 (full screen).",
            is_bool: false,
            default_val: "100",
        }],
    },
    ModuleSchema {
        dll_name: "wkPin.dll",
        display_name: "wkPin",
        summary: "Pins weapon menu (Ctrl+RMB), syncs chat lines, flashes window on join, and allows float timer.",
        default_ini: "wkPin.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "Settings",
                key: "SyncPinnedAndOpenedLines",
                label: "Sync Chat Lines",
                description: "Syncs size of opened and pinned in-game chat lines (1=on, 0=off).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Settings",
                key: "PinWeaponMenuEnable",
                label: "Enable Weapon Menu Pin",
                description: "Allow pinning weapon menu with Ctrl+Right-Click (1=on, 0=off).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Settings",
                key: "PinWeaponMenuAtStart",
                label: "Pin Weapon Menu at Start",
                description: "Automatically pin the weapon menu when a new game starts (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
            KeySchema {
                section: "Settings",
                key: "PinWeaponMenuDoNotDim",
                label: "Do Not Dim Weapon Menu",
                description: "Prevent weapon menu dimming at end of turn (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
            KeySchema {
                section: "Settings",
                key: "FlashWindowWhenUserJoinsGame",
                label: "Flash Window on Join",
                description: "Flash taskbar when a player joins a hosted game even if not host (1=on, 0=off).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Settings",
                key: "AllowFloatTimer",
                label: "Allow Float Timer",
                description: "Allow toggling replay-style float timer via Alt+Shift+Del (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkWormOrder.dll",
        display_name: "WormOrder",
        summary: "Appends worm order numbers to names and randomizes team worm order (WormBench-verified).",
        default_ini: "wkWormOrder.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkSuperFrontendHD.dll",
        display_name: "SuperFrontendHD",
        summary: "Runs menu screens at any resolution with HD graphics (WormBench-verified).",
        default_ini: "wkSuperFrontendHD.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkZoom.dll",
        display_name: "wkZoom",
        summary: "In-game camera zoom utility (conflicts with WormBench's built-in GPU zoom).",
        default_ini: "wkZoom.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkFow.dll",
        display_name: "wkFow (Fog of War)",
        summary: "Fog of War mod (conflicts with WormBench's built-in fog & netsync).",
        default_ini: "wkFow.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkAntiLag.dll",
        display_name: "AntiLag",
        summary: "Reduces in-game stutter by raising WA.exe process priority.",
        default_ini: "wkAntiLag.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkBindKeys.dll",
        display_name: "BindKeys",
        summary: "Flat key=value remapper (no [Section], e.g. home=toggle, a=enter; requires madCHook.dll).",
        default_ini: "wkBindKeys.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkGolf.dll",
        display_name: "wkGolf",
        summary: "Golf game mode for WA 3.8.1 (configured via golf.toml in WA root).",
        default_ini: "golf.toml",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkIndiMask.dll",
        display_name: "IndiMask",
        summary: "Palette-embedded destructible/indestructible map areas (3.8.0 and lower; 3.8.1 via unofficial patch).",
        default_ini: "wkIndiMask.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkMultiInstance.dll",
        display_name: "MultiInstance",
        summary: "Allows launching multiple WA instances without file conflicts.",
        default_ini: "wkMultiInstance.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkMyBlas.dll",
        display_name: "wkMyBlas",
        summary: "Custom AI/bot brain framework for local hotseat games (configured via blas.toml + brain.lua).",
        default_ini: "blas.toml",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkRopeGP.dll",
        display_name: "wkRopeGP",
        summary: "Rope/Bungee/Trick/BigRR ghost racing (WA 3.8.1; Ctrl+G/F, !ranks, !track; caches in wkRopeGP.cache).",
        default_ini: "wkRopeGP.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "General",
                key: "Enabled",
                label: "Enabled",
                description: "Enable wkRopeGP ghost playback (1=on, 0=off).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "General",
                key: "PlayerName",
                label: "Player Name",
                description: "RopeGP/TUS nickname for the blue personal-best ghost (empty = active WormNET nick).",
                is_bool: false,
                default_val: "",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkNewWave.dll",
        display_name: "NewWave",
        summary: "Plays custom .wav tracks from DATA\\Streams\\ingame and DATA\\Streams\\suddendeath.",
        default_ini: "wkNewWave.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "config",
                key: "playOnlyNewSongs",
                label: "Play Only New Songs",
                description: "Skip default WA tracks and only play custom .wav files (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
            KeySchema {
                section: "config",
                key: "debug",
                label: "Debug Popups",
                description: "Show MessageBox alerts with scanned and played track paths (1=on, 0=off).",
                is_bool: true,
                default_val: "0",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkNV3Doff.dll",
        display_name: "NV3Doff",
        summary: "Prevents NVIDIA 3D Vision from activating under Direct3D 9.",
        default_ini: "wkNV3Doff.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkRandomMaps.dll",
        display_name: "wkRandomMaps",
        summary: "Picks random maps from User\\SavedLevels on WA 3.8.1.",
        default_ini: "wkRandomMaps.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkTextMacros.dll",
        display_name: "wkTextMacros",
        summary: "Chat macros loaded from macros\\*.txt (no INI file; type /<name> or /macros in lobby/game).",
        default_ini: "",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkToolAssist.dll",
        display_name: "wkToolAssist",
        summary: "Tool-assisted slow motion, frame stepping, and save states (offline TA_*.exe; ignores wkRemapKeys <=0.25x).",
        default_ini: "wkToolAssist.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkTTS.dll",
        display_name: "wkTTS",
        summary: "Reads chat messages aloud with Flite TTS (/tts, /tts <vol>, /shutup; settings in wkTTS.ini).",
        default_ini: "wkTTS.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkExPrivateCfg.dll",
        display_name: "wkExPrivateCfg (Built-in dsound proxy)",
        summary: "Safe pre-WinMain WA.exe IAT Registry -> WA.ini virtualizer (deploys as dsound.dll; works even when launching WA directly; real HKCU stays untouched).",
        default_ini: "WA.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "Options",
                key: "LoadWormKitModules",
                label: "Load WormKit Modules",
                description: "Enable (1) or disable (0) native WA 3.8+ WormKit module loading.",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Options",
                key: "Renderer",
                label: "Renderer",
                description: "Graphics renderer (0=DirectDraw 8-bit, 1=DirectDraw 32-bit, 2=D3D7, 3=D3D9 Software, 4=D3D9 Shader [WormBench], 5=OpenGL Software, 6=OpenGL Shader).",
                is_bool: false,
                default_val: "4",
            },
            KeySchema {
                section: "Options",
                key: "WindowedMode",
                label: "Windowed Mode",
                description: "Run Worms Armageddon in a window (1) instead of fullscreen (0).",
                is_bool: true,
                default_val: "0",
            },
            KeySchema {
                section: "Options",
                key: "UseSlowFrontendWorkaround",
                label: "Slow Frontend Workaround",
                description: "Workaround for slow menu rendering on newer Windows versions.",
                is_bool: true,
                default_val: "0",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkUnlimiter.dll",
        display_name: "wkUnlimiter",
        summary: "Unlocks WA frontend controls, camera/cursor bounds, and multi-instance (WA 3.6.31 / 3.7.2.1 / 3.8 CD only).",
        default_ini: "wkUnlimiter.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[
            KeySchema {
                section: "Common",
                key: "AllowMultiInstance",
                label: "Allow Multi-Instance",
                description: "Bypass WA's single-instance semaphore check (requires WormKitDS to hook early enough).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Frontend",
                key: "EnableAllControls",
                label: "Enable All Controls",
                description: "Force CWnd::EnableWindow(TRUE) on frontend UI controls.",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Frontend",
                key: "ShowAllControls",
                label: "Show All Controls",
                description: "Force CWnd::ShowWindow(TRUE) on hidden frontend UI controls.",
                is_bool: true,
                default_val: "0",
            },
            KeySchema {
                section: "Game",
                key: "UnlockCamera",
                label: "Unlock Camera",
                description: "Remove camera boundary clamps in-game (WA 3.8 CD only).",
                is_bool: true,
                default_val: "1",
            },
            KeySchema {
                section: "Game",
                key: "UnlockCursor",
                label: "Unlock Cursor",
                description: "Remove cursor boundary clamps in-game (WA 3.8 CD only).",
                is_bool: true,
                default_val: "1",
            },
        ],
    },
    ModuleSchema {
        dll_name: "wkWMDB.dll",
        display_name: "wkWMDB",
        summary: "Downloads random maps from WMDB inside the map editor (requires madCHook.dll).",
        default_ini: "wkWMDB.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkFlamingHealthBars.dll",
        display_name: "FlamingHealthBars",
        summary: "Animated/custom team health bars ([team#] + AnimationDelay=1|2; uses healthbars\\ folder).",
        default_ini: "wkFlamingHealthBars.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[KeySchema {
            section: "team1",
            key: "AnimationDelay",
            label: "Animation Delay",
            description: "Slows down fast custom health bar animations (1 or 2).",
            is_bool: false,
            default_val: "1",
        }],
    },
    ModuleSchema {
        dll_name: "wkWndMode.dll",
        display_name: "WndMode",
        summary: "DirectDraw windowed mode wrapper.",
        default_ini: "wndmode.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkDDShot.dll",
        display_name: "DDShot",
        summary: "Takes DirectDraw screenshots (Pause key) or dumps all surfaces (Alt+Pause).",
        default_ini: "wkDDShot.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkPx.dll",
        display_name: "Project X (wkPx)",
        summary: "Legacy Project X extension module (uses PX.ini in WA root).",
        default_ini: "PX.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
    ModuleSchema {
        dll_name: "wkRubberWorm.dll",
        display_name: "RubberWorm",
        summary: "Legacy RubberWorm physics/scheme extension (superseded by WA 3.8.x built-in extended scheme options).",
        default_ini: "wkRubberWorm.ini",
        editor_kind: EditorKind::GenericIni,
        keys: &[],
    },
];

/// One key remapping entry in wkRemapKeys.ini.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemapBinding {
    pub section: String,
    pub source_vk: u16,
    pub target_vk: u16,
}

/// Parses key remappings from `wkRemapKeys.ini` (supports both `[Remap]` / `[Keys]` / `[RemapKeys]`
/// sections and root-level numeric/hex VK pairs like `65=32` or `0x41=0x20`).
pub fn parse_remap_bindings(doc: &IniDocument) -> Vec<RemapBinding> {
    let mut out = Vec::new();
    for (section, key, val) in doc.entries() {
        let sec_lower = section.to_ascii_lowercase();
        let is_remap_section = sec_lower.is_empty()
            || sec_lower == "remap"
            || sec_lower == "keys"
            || sec_lower == "remapkeys"
            || sec_lower == "keymap"
            || sec_lower == "bindings";
        if !is_remap_section {
            continue;
        }
        if let (Some(src), Some(dst)) = (parse_vk_token(&key), parse_vk_token(&val)) {
            out.push(RemapBinding {
                section: if section.is_empty() {
                    "Remap".to_string()
                } else {
                    section
                },
                source_vk: src,
                target_vk: dst,
            });
        }
    }
    out
}

pub fn write_remap_binding(doc: &mut IniDocument, binding: &RemapBinding) {
    let key = format!("{}", binding.source_vk);
    let val = format!("{}", binding.target_vk);
    let section = if binding.section.is_empty() {
        "Remap"
    } else {
        binding.section.as_str()
    };
    doc.set(section, &key, &val);
}

pub fn remove_remap_binding(doc: &mut IniDocument, binding: &RemapBinding) {
    // Remove matching decimal or hex form in either the named section or root
    let dec_key = format!("{}", binding.source_vk);
    let hex_key = format!("0x{:02X}", binding.source_vk);
    let hex_key_lo = format!("0x{:02x}", binding.source_vk);
    for sec in [binding.section.as_str(), "", "Remap", "Keys", "RemapKeys"] {
        doc.remove(sec, &dec_key);
        doc.remove(sec, &hex_key);
        doc.remove(sec, &hex_key_lo);
    }
}

pub fn parse_vk_token(raw: &str) -> Option<u16> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u16::from_str_radix(hex, 16).ok().filter(|&v| v > 0 && v <= 0xFE);
    }
    if let Ok(num) = t.parse::<u16>() {
        if num > 0 && num <= 0xFE {
            return Some(num);
        }
    }
    // Single ASCII letter/digit
    if t.len() == 1 {
        let b = t.as_bytes()[0].to_ascii_uppercase();
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Some(b as u16);
        }
    }
    vk_from_name(t)
}

pub fn vk_name(vk: u16) -> String {
    match vk {
        0x01 => "Left Mouse".into(),
        0x02 => "Right Mouse".into(),
        0x04 => "Middle Mouse".into(),
        0x05 => "Mouse X1".into(),
        0x06 => "Mouse X2".into(),
        0x08 => "Backspace".into(),
        0x09 => "Tab".into(),
        0x0D => "Enter".into(),
        0x10 => "Shift".into(),
        0x11 => "Ctrl".into(),
        0x12 => "Alt".into(),
        0x13 => "Pause".into(),
        0x14 => "Caps Lock".into(),
        0x1B => "Escape".into(),
        0x20 => "Space".into(),
        0x21 => "Page Up".into(),
        0x22 => "Page Down".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left Arrow".into(),
        0x26 => "Up Arrow".into(),
        0x27 => "Right Arrow".into(),
        0x28 => "Down Arrow".into(),
        0x2C => "Print Screen".into(),
        0x2D => "Insert".into(),
        0x2E => "Delete".into(),
        0x30..=0x39 => format!("{}", (vk as u8) as char),
        0x41..=0x5A => format!("{}", (vk as u8) as char),
        0x5B => "Left Win".into(),
        0x5C => "Right Win".into(),
        0x60..=0x69 => format!("Numpad {}", vk - 0x60),
        0x6A => "Numpad *".into(),
        0x6B => "Numpad +".into(),
        0x6D => "Numpad -".into(),
        0x6E => "Numpad .".into(),
        0x6F => "Numpad /".into(),
        0x70..=0x87 => format!("F{}", vk - 0x6F),
        0x90 => "Num Lock".into(),
        0x91 => "Scroll Lock".into(),
        0xA0 => "Left Shift".into(),
        0xA1 => "Right Shift".into(),
        0xA2 => "Left Ctrl".into(),
        0xA3 => "Right Ctrl".into(),
        0xA4 => "Left Alt".into(),
        0xA5 => "Right Alt".into(),
        0xBA => "; / :".into(),
        0xBB => "= / +".into(),
        0xBC => ", / <".into(),
        0xBD => "- / _".into(),
        0xBE => ". / >".into(),
        0xBF => "/ / ?".into(),
        0xC0 => "` / ~".into(),
        0xDB => "[ / {".into(),
        0xDC => "\\ / |".into(),
        0xDD => "] / }".into(),
        0xDE => "' / \"".into(),
        _ => format!("VK_0x{:02X}", vk),
    }
}

pub fn vk_from_name(name: &str) -> Option<u16> {
    let lower = name.trim().to_ascii_lowercase();
    let v = match lower.as_str() {
        "backspace" | "back" => 0x08,
        "tab" => 0x09,
        "enter" | "return" => 0x0D,
        "shift" => 0x10,
        "ctrl" | "control" => 0x11,
        "alt" | "menu" => 0x12,
        "pause" => 0x13,
        "capslock" | "caps lock" => 0x14,
        "esc" | "escape" => 0x1B,
        "space" | "spacebar" => 0x20,
        "pageup" | "page up" | "pgup" => 0x21,
        "pagedown" | "page down" | "pgdn" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" | "left arrow" => 0x25,
        "up" | "up arrow" => 0x26,
        "right" | "right arrow" => 0x27,
        "down" | "down arrow" => 0x28,
        "insert" | "ins" => 0x2D,
        "delete" | "del" => 0x2E,
        "lshift" | "left shift" => 0xA0,
        "rshift" | "right shift" => 0xA1,
        "lctrl" | "left ctrl" => 0xA2,
        "rctrl" | "right ctrl" => 0xA3,
        "lalt" | "left alt" => 0xA4,
        "ralt" | "right alt" => 0xA5,
        _ => {
            if let Some(rest) = lower.strip_prefix('f') {
                if let Ok(n) = rest.parse::<u16>() {
                    if (1..=24).contains(&n) {
                        return Some(0x6F + n);
                    }
                }
            }
            return None;
        }
    };
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remap_roundtrip() {
        let mut doc = IniDocument::from_bytes(b"[Remap]\r\n65=32\r\n0x44=0x0D\r\n");
        let list = parse_remap_bindings(&doc);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].source_vk, 65);
        assert_eq!(list[0].target_vk, 32);
        assert_eq!(vk_name(65), "A");
        assert_eq!(vk_name(32), "Space");
        remove_remap_binding(&mut doc, &list[0]);
        assert_eq!(parse_remap_bindings(&doc).len(), 1);
    }
}
