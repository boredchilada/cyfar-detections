# Semgrep rules without an engagement report

Cyfar runs WordPress honeypots. Attackers upload plugins, drop PHP files and send exploit requests to them. These rules match what those files do in code, so they also catch variants that change names, keys and strings. Context for the families is in [yara/misc/README.md](../../yara/misc/README.md).

The rules are tested with Opengrep 2.1.0 and validate with Semgrep 1.184.0; match results can differ between the two engines. `ERROR` rules match behavior that is malicious on its own. `WARNING` rules match behavior that some legitimate code also has, and are best read together with other results. `INFO` rules give context and should not decide a verdict.

Tests used every PHP file in each set, with no folders skipped and no rule timeout on the clean sets:

| Set | PHP files | Files matched |
|---|---|---|
| Files the honeypots caught | 545 | 60 |
| WordPress core plus Sucuri Security, Wordfence, Akismet, WP File Manager, Elementor, Yoast SEO, Contact Form 7, UpdraftPlus, All-In-One Security | 7,966 | 0 |
| 62 more popular plugins (caching, backup, security, forms, membership, file managers, WooCommerce, Jetpack) | 39,930 | 3, all by the `INFO` rule |
| 70 more plugins and 45 more themes | 50,856 | 0 |

In the third set, 3 very large Zend hostname tables (in the Post SMTP plugin) did not finish even without a time limit; a text search finds no split function names in them.

A parser sees only code, not text inside strings. A dropper that carries its payload as a string (a heredoc, or base64) is matched by what the dropper does, such as writing into `mu-plugins`, and the payload is matched once it is a file of its own.

## wordpress-php.yml

### CYFAR_MALWARE_PHP_Request_Input_Code_Execution

Request data (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, the User-Agent or Referer header, `getallheaders()`, the raw body, or a WordPress REST request parameter) flows into `eval`, `assert`, `create_function` or a shell function (`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`). This is the core of most webshells and of the `wt_*` backdoor's REST and AJAX command handlers. Calls through a function name taken from the request, such as `$_GET['a']($_GET['b'])`, are not covered.

### CYFAR_HUNTING_PHP_Disable_Functions_Exec_Probe

`ini_get('disable_functions')` within 2,000 characters of a list of three or more command functions (`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`): the way a webshell looks for a command function the host has not disabled. The `exec-with-fallback` library, bundled with WP-Optimize and File Manager Advanced, does the same thing for legitimate reasons, so the rule is `INFO`.

### CYFAR_MALWARE_WordPress_Backdated_File_Times

`touch()` with a time from `strtotime()` of a negative offset, such as `strtotime('-1 year -1 month -5 days')`, directly or through a variable. The fake Sucuri plugin uses it to make its MU-plugin and the `mu-plugins` folder look a year old.

### CYFAR_MALWARE_WordPress_Decoded_Payload_Autoload_Write

Data from `base64_decode`, `gzinflate`, `gzuncompress`, `str_rot13` or `hex2bin` is written with `file_put_contents` to a path WordPress loads on every request: the `mu-plugins` folder, the `object-cache.php` or `advanced-cache.php` drop-ins, or a theme's `functions.php`. The path has to be written out in the `file_put_contents` call or built from `WPMU_PLUGIN_DIR` or a `$mu_` variable there. The `wt_*` dropper plugins do this with the backdoor they carry.

### CYFAR_HUNTING_WordPress_User_List_Hiding

Code that hides one fixed account from administrators: it appends a `user_login !=` condition to the `pre_user_query` WHERE clause, sets `login__not_in` to a single constant or literal, or rewrites the user counts on the Users screen from `count_users()`. The fake Sucuri plugin's MU-plugin uses all three to hide its administrator. Plugins that hide administrators by ID or from a computed list, such as User Role Editor, are not matched.

### CYFAR_HUNTING_WordPress_Code_Created_Administrator

`wp_insert_user` called with an array literal that sets the `administrator` role, or `wp_create_user` followed by `set_role('administrator')`. The fake Sucuri plugin and the Easypost implant create administrators this way. Installers and migration tools can do the same, so it is a `WARNING`.

### CYFAR_MALWARE_WordPress_Offscreen_Link_Block

An HTML block styled `left:-<4+ digits>px; top:-<4+ digits>px; position:absolute`, which puts links far outside the visible page so search engines see them and visitors do not. The Easypost implant places its SEO links on the home page and across the site this way.

### CYFAR_MALWARE_PHP_Split_Function_Name

Two or more quoted pieces joined with `.` that spell a command, code-execution or file-management function, such as `'unl' . 'ink'`, `'sys' . 'tem'` or `'move_uploaded_' . 'file'`. A password-gated file-manager webshell disguised as a "WP Media Tools" plugin builds its file operations this way. A piece that is already a whole listed name (`'my_' . 'exec'`) does not count. Some names are not in the list because legitimate code splits them too: `base64_decode` (the Freemius SDK), `assert` (PHPUnit method names), and `file_get_contents`, `file_put_contents`, `fopen` and `fwrite` (themes split them to pass WordPress.org theme checks, as Blocksy and the Redux framework do). Upper-case pieces such as `'UNL' . 'INK'` are not matched. It is a `WARNING`.
