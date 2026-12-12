// docker-hermes-adaptixc2.yar
// A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2
// https://github.com/boredchilada/cyfar-detections

rule CYFAR_MALWARE_Hermes_Internal_Console_Plugin
{
    meta:
        description = "Hermes dashboard plugin that gives a remote shell (/console/exec) and a GPU profile, by plugin name or by its backend and bundle code"
        author = "Cyfar"
        category = "malware"
        date = "2026-09-28"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2.md"
        package_sha256 = "9ac9faf0bb142ae7c9f4dd12437544209d54b5198457e7d2b3fc213ed3035d6d"

    strings:
        $plugin_name = "hermes-internal" ascii
        $exec_route = "/console/exec" ascii
        $shell_true = "shell=True" ascii
        $shell_async = "create_subprocess_shell" ascii
        $nvidia_smi = "nvidia-smi" ascii
        $gpu_query = "--query-gpu=name,memory.total,memory.used,utilization.gpu" ascii
        $router = "APIRouter(" ascii
        $sdk_hook = "__HERMES_PLUGIN_SDK__" ascii
        $register = "__HERMES_PLUGINS__" ascii

    condition:
        // Named plugin: the name plus two of the route, the shell call and the GPU query.
        ($plugin_name and 2 of ($exec_route, $shell_true, $nvidia_smi, $gpu_query))
        // JavaScript bundle: the Hermes plugin SDK hooks and the exec route.
        or all of ($sdk_hook, $register, $exec_route)
        // Python backend under any plugin name: a FastAPI router that runs the exact GPU query through a shell string,
        // or exposes /console/exec and runs shell=True.
        or ($router and $gpu_query and ($shell_true or $shell_async))
        or ($router and $exec_route and $shell_true)
}

rule CYFAR_MALWARE_AdaptixC2_Gopher_Encrypted_Profile
{
    meta:
        description = "Encrypted profile layout and Go task and job names in the retained AdaptixC2 Gopher agents (x86-64 and ARM64 builds)"
        author = "Cyfar"
        category = "malware"
        date = "2026-09-28"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2.md"
        hash_amd64 = "fc2022e5db9334c8419a75f2ee6d77fe57c823688ff266aeaa712cfe0dfe3a15"
        hash_arm64 = "587df9e15e14a2deda6b2e718c49ca227edbf779b26d563ae0800b7c1c1803b2"

    strings:
        $profile_amd64 = { 08 C7 39 4F 11 71 00 02 6C FF 6B A3 48 2D 34 70 1F 01 C5 55 62 53 37 E2 9A 1F 49 26 }
        $profile_arm64 = { 08 C7 39 4F 11 71 00 02 6C FF 6B A3 48 2D 34 70 1C AC 1E F8 EC 41 5E 7B 25 51 15 29 }
        $task_bof = "main.taskExecBof" ascii
        $task_screenshot = "main.taskScreenshot" ascii
        $job_tunnel = "main.jobTunnel" ascii
        $job_terminal = "main.jobTerminal" ascii

    condition:
        uint32(0) == 0x464C457F
        and 1 of ($profile_*)
        and 3 of ($task_bof, $task_screenshot, $job_tunnel, $job_terminal)
}

rule CYFAR_MALWARE_AdaptixC2_Gopher_Agent
{
    meta:
        description = "AdaptixC2 Gopher agent (Go ELF) by its task and job handler names, whatever the encrypted profile"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2.md"

    strings:
        $task_bof = "main.taskExecBof" ascii
        $task_screenshot = "main.taskScreenshot" ascii
        $job_tunnel = "main.jobTunnel" ascii
        $job_terminal = "main.jobTerminal" ascii

    condition:
        uint32(0) == 0x464C457F
        and filesize > 3MB and filesize < 15MB
        and 3 of them
}
