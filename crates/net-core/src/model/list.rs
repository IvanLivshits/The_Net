use super::{GIB, Model};

const MB: u64 = 1_000_000;
const NO_THINKING: &str = " /no_think";
const LICENCE: &str = "Apache-2.0";

pub(super) fn built_in() -> Vec<Model> {
    vec![
        qwen(Entry {
            id: "qwen3-0.6b",
            name: "Qwen3 0.6B",
            repo: "Qwen/Qwen3-0.6B-GGUF",
            commit: "23749fefcc72300e3a2ad315e1317431b06b590a",
            file: "Qwen3-0.6B-Q8_0.gguf",
            bytes: 639_446_688,
            memory: 800 * MB,
            from_memory: 0,
            good_for: "Short and simple answers. It is fast on any machine.",
            sha256: "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031",
        }),
        qwen(Entry {
            id: "qwen3-1.7b",
            name: "Qwen3 1.7B",
            repo: "Qwen/Qwen3-1.7B-GGUF",
            commit: "90862c4b9d2787eaed51d12237eafdfe7c5f6077",
            file: "Qwen3-1.7B-Q8_0.gguf",
            bytes: 1_834_426_016,
            memory: 2000 * MB,
            from_memory: 12 * GIB,
            good_for: "Everyday questions and short texts.",
            sha256: "061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a",
        }),
        qwen(Entry {
            id: "qwen3-4b",
            name: "Qwen3 4B",
            repo: "Qwen/Qwen3-4B-GGUF",
            commit: "bc640142c66e1fdd12af0bd68f40445458f3869b",
            file: "Qwen3-4B-Q4_K_M.gguf",
            bytes: 2_497_280_256,
            memory: 4500 * MB,
            from_memory: 24 * GIB,
            good_for: "Longer texts and harder questions. It is the slowest of the three.",
            sha256: "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5",
        }),
    ]
}

struct Entry {
    id: &'static str,
    name: &'static str,
    repo: &'static str,
    commit: &'static str,
    file: &'static str,
    bytes: u64,
    memory: u64,
    from_memory: u64,
    good_for: &'static str,
    sha256: &'static str,
}

fn qwen(entry: Entry) -> Model {
    Model {
        id: entry.id.to_string(),
        name: entry.name.to_string(),
        file: entry.file.to_string(),
        bytes: entry.bytes,
        memory: entry.memory,
        from_memory: entry.from_memory,
        licence: LICENCE.to_string(),
        good_for: entry.good_for.to_string(),
        url: format!(
            "https://huggingface.co/{}/resolve/{}/{}",
            entry.repo, entry.commit, entry.file
        ),
        sha256: entry.sha256.to_string(),
        after_request: NO_THINKING.to_string(),
    }
}
