# YARA rules without an engagement report

Cyfar runs WordPress honeypots. Attackers upload plugins, drop PHP files and send exploit requests to them. Some of these files have no report, but they are worth detecting. Their rules live here, with the context a report would give.

Each rule was tested against the honeypot captures it was written for, and against WordPress core plus nine widely used plugins (Sucuri Security, Wordfence, Akismet, WP File Manager, Elementor, Yoast SEO, Contact Form 7, UpdraftPlus, All-In-One Security): 11,449 `.php`, `.css`, `.js`, `.txt`, `.ini` and `.inc` files, with no match.

Sample hashes are listed only for files seen unchanged from several sources. The other samples carry keys or tokens unique to one target, so their hashes are not published.

## wordpress-php-backdoors.yar

### CYFAR_MALWARE_WordPress_WT_Backdoor_Dropper_And_Dumper

A family of fake plugins with random names (`quick-config-lite`, `lite-module-kit`, `clean-module-hub` and others). The main plugin file holds a base64 copy of a backdoor that registers the REST route `wt/v1/op` and the AJAX action `wt_op`. The plugin writes the backdoor into `mu-plugins`, and falls back to `object-cache.php`, the theme's `functions.php` or `advanced-cache.php`. The backdoor runs commands, evaluates PHP, updates itself, keeps a `.bak` copy, and spreads copies into `mu-plugins`, `uploads`, themes, plugins and `wp-content`. Each copy has its own function prefix (`wt_<six letters>`) and key. The same plugins carry a database dumper under a random file name (its header calls it `dumper.php`) that returns `wp-config.php` and the WordPress database as base64 gzip JSON, and a `check_file.php` that prints `STATUS|OK`.

The rule matches the backdoor in plain text, the base64 copy inside the dropper plugin, and the dumper.

- Dumper, seen unchanged in several plugins: `1c33e4c01ee56d70f7fb701d04762a930ec4b394c1b4de5f27ee6bbae5f94e1b`

### CYFAR_MALWARE_WordPress_Fake_Sucuri_Hidden_Admin

A plugin named "Sucuri App Setup" that has nothing to do with Sucuri. On activation it creates the administrator `sucuriapp`, writes `mu-plugins/sucuri-app-core.php`, backdates that file and the `mu-plugins` folder with `touch()`, and deletes itself. The MU-plugin hides the account from the user list, the user counts and the REST API users endpoint. The rule also matches other plugins that create an administrator and add the same hiding filters.

- `c8e07067f95d3281e2070033dfe639da71603cee2f136b0b3b79109d82b596d0`

### CYFAR_MALWARE_WordPress_Easypost_SEO_Implant

An endpoint that calls itself "Easypost". It accepts signed requests, publishes posts, places links off-screen on the home page and across the site, tracks hidden administrator accounts, and installs MU-plugin runtimes (`easypost-runtime.php`, `easypost-sitewide-runtime.php`, `site-health-runtime.php`) that it updates from signed releases. The code contains no `eval` or shell calls, so generic webshell rules miss it.

### CYFAR_MALWARE_PHP_UserAgent_Cookie_Split_Backdoor

A PHP backdoor of one to three lines, uploaded with names such as `settings-readmy.txt` and `config.ini`. It acts only when the User-Agent contains `18.025.01.1022`. It joins a base64 value from the `session_id_wp` cookie with one from the Referer (`v=1.<base64>`), then runs the result with `eval`, an `include` of a `data://` URL, a temporary file, or a shell function. The rule matches this kit and other small files that join User-Agent, Referer and cookie values in the same way.

### CYFAR_ATTACK_PHP_Pearcmd_Config_Create_Body

The body of a `pearcmd.php` `config-create` request. PEAR writes it to disk as a configuration file, and the attacker puts PHP code in the directory fields, so a file inclusion of that file runs the code. Most bodies the honeypots received only print a marker string or `php_uname()` to test for code execution. The rule matches the saved file or the captured body.

### CYFAR_ATTACK_WordPress_FontFace_Traversal_PHP_Drop

A CSS body with an `@font-face` rule whose font URL climbs directories with `../` and ends in a `.php` file. It is sent to plugins that download and cache web fonts, so the plugin saves an attacker's PHP file inside the site. In the captures the dropped files were webshells: `wp-media-cache.php` in `wp-content/uploads/`, and the RSX shell `rsx_<random>.php` in a plugin folder.
