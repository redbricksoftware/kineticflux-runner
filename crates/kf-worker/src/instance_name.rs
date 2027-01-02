//! A name for one start of this program that people can tell apart in a list, such as "brave-amber-otter".

use rand::seq::SliceRandom;

const ADJECTIVES: &[&str] = &[
    "brave", "calm", "clever", "bold", "bright", "swift", "quiet", "eager",
    "gentle", "happy", "keen", "lively", "merry", "noble", "proud", "rapid",
    "sturdy", "witty", "zesty", "agile", "cosmic", "dapper", "fabled", "jolly",
    "lucky", "mellow", "nimble", "plucky", "radiant", "spry", "sunny", "vivid",
    "wily", "fierce", "humble", "placid", "rugged", "serene", "stout", "valiant",
];

const COLORS: &[&str] = &[
    "amber", "azure", "beige", "cobalt", "coral", "crimson", "cyan", "emerald",
    "golden", "indigo", "ivory", "jade", "lavender", "lime", "maroon", "mint",
    "olive", "onyx", "pearl", "plum", "ruby", "rust", "saffron", "scarlet",
    "sienna", "slate", "teal", "topaz", "umber", "violet", "wheat", "cerulean",
];

const ANIMALS: &[&str] = &[
    "otter", "falcon", "lynx", "heron", "badger", "marten", "osprey", "raven",
    "stoat", "tapir", "vervet", "walrus", "yak", "zebra", "bison", "cobra",
    "dingo", "egret", "ferret", "gecko", "hawk", "ibis", "jackal", "koala",
    "lemur", "mongoose", "newt", "ocelot", "panther", "quail", "raccoon", "shrew",
];

pub fn random() -> String {
    let word = |words: &[&'static str]| *words.choose(&mut rand::thread_rng()).expect("there are words");
    [word(ADJECTIVES), word(COLORS), word(ANIMALS)].join("-")
}
