//! Plays one variant of a sound of the app one time on the default speaker of the system,
//! for a person who chooses between the variants. It opens nothing but the speaker.
//!
//! `cargo run -p net-voice --example sounds -- ring 2` plays the second ring. With no
//! arguments it prints each variant and plays nothing.

use std::{env, error::Error, sync::atomic::AtomicBool};

use net_voice::{AppSound, Chosen, System, play_variant};

const SOUNDS: [(&str, AppSound); 3] = [
    ("ring", AppSound::Ring),
    ("wait", AppSound::Waiting),
    ("end", AppSound::Ended),
];

fn list() {
    for (name, sound) in SOUNDS {
        for (variant, number) in sound.variants().iter().zip(1..) {
            println!(
                "{name} {number}: {}. {}",
                variant.words(),
                variant.numbers()
            );
        }
    }
    println!("The app uses the first variant of each sound.");
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [name, number] = arguments.as_slice() else {
        list();
        return Ok(());
    };
    let sound = SOUNDS.iter().find(|(known, _)| known == name);
    let (_, sound) = sound.ok_or("the sound is ring, wait or end")?;
    let place = number
        .parse::<usize>()
        .ok()
        .and_then(|at| at.checked_sub(1));
    let variant = place.and_then(|at| sound.variants().get(at));
    let variant = variant.ok_or("the variant is 1, 2 or 3")?;
    play_variant(
        &System,
        &Chosen::default(),
        variant,
        false,
        &AtomicBool::new(false),
    )?;
    Ok(())
}
