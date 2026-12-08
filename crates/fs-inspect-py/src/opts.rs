//! The library's options as Python classes ([`options!`]): built with keyword arguments,
//! each `None` the library's default, every field readable.

use std::time::Duration;

use pyo3::prelude::*;

use crate::kinds::{F, Flagged, K, Registered};
use fs_inspect::ReadContext;

/// A field of an option as Python passes and reads it.
pub trait Field<R> {
    fn into_rust(self) -> R;
    fn from_rust(r: &R) -> Self;
}

macro_rules! same {
    ($($t:ty),*) => {
        $(impl Field<$t> for $t {
            fn into_rust(self) -> $t {
                self
            }
            fn from_rust(r: &$t) -> Self {
                r.clone()
            }
        })*
    };
}

same!(u32, u64, usize, bool, Option<String>, Vec<String>, Duration);

/// A depth limit, `None` for none (an `Option` of its own, so an argument of it can default
/// to `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoPyObject)]
#[pyo3(transparent)]
pub struct Depth(pub Option<usize>);

impl<'a, 'py> FromPyObject<'a, 'py> for Depth {
    type Error = PyErr;

    fn extract(ob: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        ob.extract().map(Depth)
    }
}

impl Field<Option<usize>> for Depth {
    fn into_rust(self) -> Option<usize> {
        self.0
    }
    fn from_rust(r: &Option<usize>) -> Self {
        Depth(*r)
    }
}

impl<T: Registered> Field<T> for K<T> {
    fn into_rust(self) -> T {
        self.0
    }
    fn from_rust(r: &T) -> Self {
        K(*r)
    }
}

impl<T: Flagged> Field<T> for F<T> {
    fn into_rust(self) -> T {
        self.0
    }
    fn from_rust(r: &T) -> Self {
        F(*r)
    }
}

impl Field<Vec<fs_inspect::VolumeIndex>> for Vec<u32> {
    fn into_rust(self) -> Vec<fs_inspect::VolumeIndex> {
        self.into_iter().map(fs_inspect::VolumeIndex).collect()
    }
    fn from_rust(r: &Vec<fs_inspect::VolumeIndex>) -> Self {
        r.iter().map(|v| v.0).collect()
    }
}

impl Field<Option<std::path::PathBuf>> for Option<std::path::PathBuf> {
    fn into_rust(self) -> Option<std::path::PathBuf> {
        self
    }
    fn from_rust(r: &Option<std::path::PathBuf>) -> Self {
        r.clone()
    }
}

/// A read context as Python gives it ([`ReadContext`]): any object, `None` for none. A source
/// gets back the very object.
#[derive(Debug)]
pub struct Context(pub Option<Py<PyAny>>);

/// The object a [`Context`] holds, inside the library's [`ReadContext`].
#[derive(Debug)]
struct Held(Py<PyAny>);

impl Context {
    /// `ctx`'s object, `None` when it holds none (or one not given from Python).
    pub fn of(py: Python<'_>, ctx: &ReadContext) -> Py<PyAny> {
        ctx.get::<Held>().map_or_else(|| py.None(), |h| h.0.clone_ref(py))
    }

    pub fn into_rust(self) -> ReadContext {
        self.0.map_or_else(ReadContext::default, |o| ReadContext::new(Held(o)))
    }
}

impl<'a, 'py> FromPyObject<'a, 'py> for Context {
    type Error = PyErr;

    fn extract(ob: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        Ok(Context((!ob.is_none()).then(|| ob.to_owned().unbind())))
    }
}

impl<'py> IntoPyObject<'py> for Context {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = std::convert::Infallible;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(self.0.map_or_else(|| py.None().into_bound(py), |o| o.into_bound(py)))
    }
}

impl Field<ReadContext> for Context {
    fn into_rust(self) -> ReadContext {
        Context::into_rust(self)
    }
    fn from_rust(r: &ReadContext) -> Self {
        Python::attach(|py| {
            let o = Context::of(py, r);
            Context((!o.is_none(py)).then_some(o))
        })
    }
}

/// An options class over `$rust`: `Name(*, field=None, ...)`, each field a property.
macro_rules! options {
    ($name:ident($rust:ty) { $($f:ident : $t:ty),* $(,)? } $({ $($body:tt)* })?) => {
        #[pyclass(module = "fs_inspect", frozen, from_py_object)]
        #[derive(Debug, Clone, Default)]
        pub struct $name(pub $rust);

        #[pymethods]
        impl $name {
            #[new]
            #[pyo3(signature = (*, $($f = None),*))]
            #[allow(clippy::too_many_arguments)]
            fn py_new($($f: Option<$t>),*) -> Self {
                #[allow(unused_mut)]
                let mut o = <$rust>::default();
                $(if let Some(v) = $f {
                    o.$f = $crate::opts::Field::into_rust(v);
                })*
                $name(o)
            }
            $(
                #[getter]
                fn $f(&self) -> $t {
                    $crate::opts::Field::from_rust(&self.0.$f)
                }
            )*
            fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
                $crate::values::repr(slf.as_any(), stringify!($name), &[$(stringify!($f)),*])
            }
            fn __eq__(slf: &Bound<'_, Self>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
                $crate::values::eq_fields(slf.as_any(), other, Some(&[$(stringify!($f)),*]))
            }
            fn __hash__(slf: &Bound<'_, Self>) -> PyResult<isize> {
                $crate::values::hash_fields(slf.as_any(), Some(&[$(stringify!($f)),*]))
            }
            fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
                $crate::values::reduce(slf.as_any(), &[$(stringify!($f)),*])
            }
            /// A copy with the given fields (keywords of the constructor) changed.
            #[pyo3(signature = (**changes))]
            fn replace<'py>(
                slf: &Bound<'py, Self>,
                changes: Option<&Bound<'py, pyo3::types::PyDict>>,
            ) -> PyResult<Bound<'py, PyAny>> {
                $crate::values::replace(slf.as_any(), &[$(stringify!($f)),*], changes)
            }
            $($($body)*)?
        }
    };
}
pub(crate) use options;
