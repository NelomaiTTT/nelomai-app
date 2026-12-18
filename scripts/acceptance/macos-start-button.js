// osascript -l JavaScript macos-start-button.js <verified QA runtime PID>
function run(argv) {
    if (argv.length !== 1 || !/^[1-9][0-9]*$/.test(argv[0])) throw Error("Expected a runtime PID");
    const processes = Application("System Events").applicationProcesses.whose({
        unixId: Number(argv[0])
    })();
    if (processes.length !== 1) throw Error("Expected one QA runtime");
    const process = processes[0];
    const matches = [];
    if (process.visible() && process.frontmost()) {
        for (const w of process.windows()) {
            if (w.name() !== "Nelomai" || w.attributes.byName("AXMinimized").value()) continue;
            if (!w.attributes.byName("AXFocused").value() || w.sheets().length) continue;
            for (const b of w.entireContents()) {
                if (b.role() !== "AXButton") continue;
                const title = b.title() || b.description() || "";
                const match = /^(Старт|Стоп)(?:\s|$)/.exec(title);
                if (!match) continue;
                const [x, y] = b.position(), [width, height] = b.size();
                const [left, top] = w.position(), [ww, wh] = w.size();
                matches.push({
                    action: match[1] === "Старт" ? "start" : "stop",
                    enabled: b.enabled() === true,
                    at_ms: Date.now(),
                    visible: width > 0 && height > 0 && x + width/2 >= left && x + width/2 < left + ww
                        && y + height/2 >= top && y + height/2 < top + wh
                });
            }
        }
    }
    const state = matches.length === 1 ? matches[0] : {action:"other", enabled:false, visible:false, at_ms:Date.now()};
    return JSON.stringify(state);
}
