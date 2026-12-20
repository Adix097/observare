rule {
    id = "T-LS",
    name = "ls executed",
    description = "A process ran ls.",
    severity = "low",
    condition = function(event)
        return event.type == "PROCESS_EXEC"
            and event.result == "SUCCESS"
            and event.target ~= nil
            and event.target:match("/ls$") ~= nil
    end
}