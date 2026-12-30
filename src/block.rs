mod blockref;
mod chunkerator;
mod chunkmeta;
pub mod fastcdc;
mod fileref;
mod index;

pub(crate) use blockref::BlockRef;
pub use chunkerator::chunk_bytes;
pub use chunkerator::Chunkerator;
pub use chunkmeta::ChunkMeta;
pub use fastcdc::{AVG_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
pub use fileref::FileRef;
pub use index::IndexReporter;
pub use index::PlainIndex;
pub use index::CURRENT_INDEX_VERSION;
pub use index::INDEX_FILENAME;

#[cfg(test)]
mod test {
    use std::collections::{HashMap, HashSet};
    use std::path::Path;

    use super::blockref::BlockRef;
    use super::{ChunkMeta, Chunkerator, FileRef, PlainIndex};
    use crate::error::BluError;
    use crate::hash::Hash;
    use crate::io::Position;

    const TEST_BLOCKS_DIR_T1: &str = "test/blocks/t1/";

    // Files in `test/blocks/t1`:
    // - file1.txt: 16384 bytes
    // - file2.txt: 4096 bytes ('a' * 4095 + '\n')
    // - file3.txt: 4096 bytes (same bytes as file2.txt)
    // - file4.txt: 4096 bytes ('c' * 4095 + '\n')
    // - file5.txt: 1024 bytes ('a' * 1023 + '\n')
    //
    // Every one of them is smaller than `MIN_CHUNK_SIZE`, so each file is a
    // single chunk whose hash is the file's own Blake3-256 multihash.

    // 'a' * 4095 + '\n'
    const HASH_A_4095_NEWLINE: &str =
        "1e2096327aafb1bea0248a1c5f68b02750f868fcf92e3b2255931f3de99703188354";
    // 'c' * 4095 + '\n'
    const HASH_C_4095_NEWLINE: &str =
        "1e20749ec9c777ebae8b48e8ee2ecc795d0804cecbbcf97ecd8197841946e7a55eba";
    // 'a' * 1023 + '\n'
    const HASH_A_1023_NEWLINE: &str =
        "1e206e65b63b80ff0206f36149096359cb3fb337bc215de82710c5c117f43afcfa39";
    // 'a' * 4095 + '\n' + 'b' * 4095 + '\n' + 'c' * 4095 + '\n' + 'd' * 4095 + '\n'
    const HASH_FILE1_ABCD4096_16384: &str =
        "1e20ba3a13d579f962c37f18a8f51080b0e768cb6459934e0f3f279e9f18ab86a887";

    fn read_from_disk<P: AsRef<Path>>(filepath: P) -> Result<Vec<ChunkMeta>, BluError> {
        Chunkerator::new(filepath)?
            .map(|chunk| chunk.map(|c| ChunkMeta::new(&c)))
            .collect()
    }

    #[test]
    fn read_blocks() {
        let file1_path = Path::new(TEST_BLOCKS_DIR_T1).join("file1.txt");
        let chunk_metas1 = read_from_disk(file1_path).unwrap();
        assert_eq!(
            chunk_metas1,
            vec![ChunkMeta {
                hash: Hash::from(HASH_FILE1_ABCD4096_16384),
                size: 16384,
            }]
        );

        let file2_path = Path::new(TEST_BLOCKS_DIR_T1).join("file2.txt");
        let chunk_metas2 = read_from_disk(file2_path).unwrap();
        assert_eq!(
            chunk_metas2,
            vec![ChunkMeta {
                hash: Hash::from(HASH_A_4095_NEWLINE),
                size: 4096,
            }]
        );

        let file3_path = Path::new(TEST_BLOCKS_DIR_T1).join("file3.txt");
        let chunk_metas3 = read_from_disk(file3_path).unwrap();
        assert_eq!(chunk_metas2, chunk_metas3);

        let file4_path = Path::new(TEST_BLOCKS_DIR_T1).join("file4.txt");
        let chunk_metas4 = read_from_disk(file4_path).unwrap();
        assert_eq!(
            chunk_metas4,
            vec![ChunkMeta {
                hash: Hash::from(HASH_C_4095_NEWLINE),
                size: 4096,
            }]
        );

        let file5_path = Path::new(TEST_BLOCKS_DIR_T1).join("file5.txt");
        let chunk_metas5 = read_from_disk(file5_path).unwrap();
        assert_eq!(
            chunk_metas5,
            vec![ChunkMeta {
                hash: Hash::from(HASH_A_1023_NEWLINE),
                size: 1024,
            }]
        );
    }

    fn helper_files_map() -> HashMap<Hash, FileRef> {
        HashMap::from([
            (
                Hash::from(HASH_FILE1_ABCD4096_16384),
                FileRef {
                    chunkmetas: vec![ChunkMeta {
                        hash: Hash::from(HASH_FILE1_ABCD4096_16384),
                        size: 16384,
                    }],
                    paths: HashSet::from(["test/blocks/t1/file1.txt".into()]),
                },
            ),
            (
                Hash::from(HASH_A_4095_NEWLINE),
                FileRef {
                    chunkmetas: vec![ChunkMeta {
                        hash: Hash::from(HASH_A_4095_NEWLINE),
                        size: 4096,
                    }],
                    paths: HashSet::from([
                        "test/blocks/t1/file2.txt".into(),
                        "test/blocks/t1/file3.txt".into(),
                    ]),
                },
            ),
            (
                Hash::from(HASH_C_4095_NEWLINE),
                FileRef {
                    chunkmetas: vec![ChunkMeta {
                        hash: Hash::from(HASH_C_4095_NEWLINE),
                        size: 4096,
                    }],
                    paths: HashSet::from(["test/blocks/t1/file4.txt".into()]),
                },
            ),
            (
                Hash::from(HASH_A_1023_NEWLINE),
                FileRef {
                    chunkmetas: vec![ChunkMeta {
                        hash: Hash::from(HASH_A_1023_NEWLINE),
                        size: 1024,
                    }],
                    paths: HashSet::from(["test/blocks/t1/file5.txt".into()]),
                },
            ),
        ])
    }

    fn helper_blocks_map() -> HashMap<Hash, BlockRef> {
        HashMap::from([
            (
                Hash::from(HASH_FILE1_ABCD4096_16384),
                BlockRef {
                    references: HashMap::from([(
                        Hash::from(HASH_FILE1_ABCD4096_16384),
                        Position {
                            offset: 0,
                            size: 16384,
                        },
                    )]),
                },
            ),
            (
                Hash::from(HASH_A_4095_NEWLINE),
                BlockRef {
                    references: HashMap::from([(
                        Hash::from(HASH_A_4095_NEWLINE),
                        Position {
                            offset: 0,
                            size: 4096,
                        },
                    )]),
                },
            ),
            (
                Hash::from(HASH_C_4095_NEWLINE),
                BlockRef {
                    references: HashMap::from([(
                        Hash::from(HASH_C_4095_NEWLINE),
                        Position {
                            offset: 0,
                            size: 4096,
                        },
                    )]),
                },
            ),
            (
                Hash::from(HASH_A_1023_NEWLINE),
                BlockRef {
                    references: HashMap::from([(
                        Hash::from(HASH_A_1023_NEWLINE),
                        Position {
                            offset: 0,
                            size: 1024,
                        },
                    )]),
                },
            ),
        ])
    }

    #[test]
    fn indexes() {
        let index = PlainIndex::new(TEST_BLOCKS_DIR_T1).unwrap();

        assert_eq!(index.files, helper_files_map());
        assert_eq!(index.blocks, helper_blocks_map());
    }
}
